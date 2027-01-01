"""Checkpoint, resume, identity and schema checks for the verbose export, without Java or Ghidra.

A small fake stands in for SptVerboseExport.java. It follows the same file contract: an analysis
launch that saves the project, then an export launch that writes parts under records/,
checkpoint.json before the first item, after every N items and at the end of each kind, and one
status word. The reader qualification runs the real script through a kill and a resume.
"""

import argparse
import contextlib
import copy
import errno
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import signal
import sqlite3
import sys
import threading
import time
from contextlib import suppress
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import answers
import pytest
from jsonschema import Draft7Validator

from commands import cores as machine_cores, ghidra_sqlite, search_jobs
from commands.ghidra_reader import __main__ as cli
from commands.ghidra_reader import config as server_config
from commands.ghidra_reader import build, earlier, export_check, gaps, job_answers, local_project, runtime, verbose_export as ve


BUILD = "b" * 64
DATA = b"verbose export fixture binary"

FUNCTION = {
    "format": ve.FORMAT, "kind": "function", "id": "function:00401000", "name": "main", "status": "complete",
    "address": "00401000", "entry": "00401000", "qualified_name": "main", "namespace": "Global",
    "is_external": False, "is_thunk": False, "is_inline": False, "no_return": False, "has_varargs": False,
    "custom_storage": False, "signature": "int main(void)", "signature_source": "IMPORTED",
    "cyclomatic_complexity": 1,
    "calling_convention": "__stdcall", "return_type": {"name": "int", "path": "/int", "size": 4},
    "body": [{"start": "00401000", "end": "00401018"}], "body_size": 25,
    "parameters": [{"ordinal": 0, "name": "argc", "type": {"name": "int", "path": "/int", "size": 4},
                    "storage": "EDI:4", "stack_offset": None, "source": "IMPORTED", "comment": None}],
    "locals": [{"name": "local_c", "type": {"name": "int", "path": "/int", "size": 4}, "storage": "Stack[-0xc]:4",
                "stack_offset": -12, "source": "DEFAULT", "comment": None, "first_use_offset": 0}],
    "stack_frame": {"frame_size": 16, "local_size": 8, "parameter_size": 0, "parameter_offset": 8,
                    "return_address_offset": 0},
    "tags": [], "thunk_target": None, "thunk_final_target": None, "external": None,
    "comments": {"function": None, "repeatable": None,
                 "listing": [{"address": "00401004", "type": "eol", "text": "convert"}]},
    "disassembly": [{"address": "00401000", "bytes": "55", "text": "PUSH RBP"}], "instruction_count": 1,
    "callees": [{"call_site": "0040100a", "target": "00401100", "name": "puts", "is_thunk": True,
                 "is_external": False}],
    "imported_calls": [{"call_site": "0040100a", "name": "puts",
                        "external": {"library": "libc.so.6", "label": "puts", "original_name": None,
                                     "address": None}}],
    "strings": [{"from": "00401005", "address": "00402000", "value": "hello"}],
    "data_references": [{"from": "00401010", "to": "00404000", "type": "READ", "symbol": "counter"}],
    "constants": [{"hex": "0x14", "signed": 20, "count": 1}],
    "callers": [{"call_site": "00400478", "function": "00400450", "name": "_start"}],
    "decompiled": {"c": "int main(void)\n{\n  return 0;\n}\n", "signature": "int main(void);", "error": None},
    "memory": {"status": "complete", "unknown_bases": 0, "addresses": [], "accesses": [
        {"instruction": "00401010", "base": {"kind": "global"}, "offset": 0x404000, "width": 4, "kind": "read",
         "steps": [], "anchor": 0x404000, "loop": False, "certain": True, "others": False}]},
}
DATA_TYPE = {
    "format": ve.FORMAT, "kind": "data_type", "id": "data_type:/demo/point", "name": "point", "status": "complete",
    "path": "/demo/point", "category": "/demo", "class": "structure", "size": 8, "alignment": 4,
    "description": None, "source_archive": None, "packed": True,
    "members": [{"offset": 0, "ordinal": 0, "name": "x", "type": {"name": "int", "path": "/int", "size": 4},
                 "size": 4, "bitfield": False, "comment": None}],
}
STRING = {
    "format": ve.FORMAT, "kind": "string", "id": "string:00402000", "name": "s_hello", "status": "complete",
    "address": "00402000", "label": "s_hello", "symbol_source": "DEFAULT",
    "data_type": {"name": "string", "path": "/string", "size": -1}, "length": 6, "value": "hello",
    "comments": {}, "references": [{"from": "00401005", "type": "DATA", "function": "00401000",
                                    "function_name": "main"}],
}


GLOBAL = {
    **STRING, "address": "00404000", "label": "counter", "length": 4, "value": "7h",
    "data_type": {"name": "int", "path": "/int", "size": 4}, "references": [], "namespace": "Global",
    "length_from": "data", "inside": None, "typed": True, "leaf_count": 1, "chunk_ids": ["global_fields:00404000+0-4"],
    "block": {"name": ".data", "initialized": True, "write": True, "execute": False}, "fields_left_out": None,
    "structs": [], "long_arrays": [], "bytes_sha256": "a" * 64,
}
GLOBAL_FIELDS = {
    "format": ve.FORMAT, "status": "complete", "global": "global:00404000", "address": "00404000",
    "range": {"start": 0, "end": 4}, "typed": True, "references": [],
    "rows": [{"key": "00404000+0x0/4", "offset": 0, "length": 4, "bit_offset": None, "bit_size": None,
              "views": [{"path": "", "type": "/int", "type_class": "s32", "value": 7}]}],
}


MEMORY = {
    "format": ve.FORMAT, "status": "complete", "address": "00404000", "block": ".data", "length": 4,
    "bytes_hex": "07000000",
}


def record(kind, index):
    template = {"function": FUNCTION, "data_type": DATA_TYPE, "string": STRING, "global": GLOBAL, "memory": MEMORY,
                "global_fields": GLOBAL_FIELDS}[kind]
    item = copy.deepcopy(template)
    item["kind"] = kind
    item["id"] = f"{kind}:{index:08x}"
    item["name"] = f"{kind}_{index}"
    if kind == "data_type":
        item["path"] = f"/demo/{item['name']}"
    return item


def load_properties(path):
    """Read the subset of the Java properties format that the reader writes."""
    values = {}
    for line in Path(path).read_text(encoding="ascii").splitlines():
        out, key, i = [], None, 0
        while i < len(line):
            char = line[i]
            if char == "\\":
                nxt = line[i + 1]
                if nxt == "u":
                    out.append(chr(int(line[i + 2:i + 6], 16)))
                    i += 6
                    continue
                out.append({"n": "\n", "r": "\r", "t": "\t"}.get(nxt, nxt))
                i += 2
                continue
            if char == "=" and key is None:
                key, out = "".join(out), []
            else:
                out.append(char)
            i += 1
        values[key] = "".join(out).encode("utf-16", "surrogatepass").decode("utf-16")
    return values


class FakeScript:
    """Writes what SptVerboseExport.java writes, with switches for a kill, a stop and a changed analysis."""

    def __init__(self, items):
        self.items = items
        self.undecompiled = set()
        # What the real script says of a saved program: the file that it came from, and whether Ghidra used its debug info.
        self.original, self.debug_info_used = None, None
        self.blank = set()
        # Functions that ran out of time during another try, and what every one that has no usable C says about these tries.
        self.hurried = set()
        self.tried = {}
        self.slow = set()
        # How many seconds a function needs. With less it runs out of time.
        self.needs = {}
        # The launch of the export, counted from 1, that a signal stops or that dies.
        self.stops, self.dies, self.exports = 0, 0, 0
        self.crash_after = None
        self.torn = False
        self.finder_ends = True
        self.stop_at = None
        self.fingerprint_salt = ""
        self.analysis_crash = False
        self.analysis_timed_out = False
        self.cut = None
        self.dies_going_on, self.unsaved_going_on = False, False
        self.save_fails = False
        self.program_missing = False
        self.launches = 0
        self.asked = set()
        self.analyses = 0
        self.copy_outcome = "copied"
        self.copies = []
        self.noted = hashlib.sha256(DATA).hexdigest()
        # The programs of the local project, in the order of their paths.
        self.programs = ["/firmware/sample"]
        self.repair_log = b"INFO  REPORT: Save succeeded for processed file: /sample (HeadlessAnalyzer)\n"
        self.checks, self.killed, self.check = 0, 0, FakeCheck.answer
        self.saves, self.save = 0, FakeSave.answer
        self.repairs, self.repair_fails, self.changes_cut, self.switches = [], False, False, "5 2 0 3"

    def __call__(self, command):
        self.launches += 1
        cfg = load_properties(command[-1])
        project = Path(command[1])
        status = Path(cfg["status"])
        assert command[2] == ve.PROJECT_NAME and "-deleteProject" not in command
        if command[-2] == ve.COPY_SCRIPT.name:
            # A launch with no program: it may neither import, analyze nor open one.
            assert not {"-import", "-process", "-postScript"} & set(command) and not any(project.iterdir())
            self.copies.append(cfg)
            outcome = self.copy_outcome
            if "packed" in cfg:
                assert Path(cfg["packed"]).read_bytes() == DATA and "SPT_COPY_USER" not in os.environ
            if "project" in cfg:
                # Only the reader's own copy, whose owner is the reader, reaches Ghidra.
                taken = Path(cfg["folder"]) / f"{cfg['project']}.rep"
                assert (taken / "project.prp").read_bytes() == local_project.PROPERTIES and (taken / "idata/program").read_bytes() == DATA
                path = cfg["path"] or (self.programs[0] if len(self.programs) == 1 else "")
                Path(cfg["programs"]).write_text(json.dumps({"path": path, "count": len(self.programs), "first": self.programs[:20]}))
                outcome = "refused NO_PATH" if not path else outcome if path in self.programs else "refused PATH_NOT_FOUND"
            (project / (ve.PROJECT_NAME + ".gpr")).write_bytes(b"")
            (project / (ve.PROJECT_NAME + ".rep")).mkdir()
            (project / (ve.PROJECT_NAME + ".rep") / "project.prp").write_text(
                f'OWNER VALUE="{"viewer" if "host" in cfg else "reader"}"')
            status.write_text(outcome + "\n")
            return 0
        if cfg["mode"] == "analysis":
            # The script analyzes, so that it can say how far it is. Ghidra's launcher must not do it too.
            assert "-noanalysis" in command and cfg["going"].endswith("/analysis-goes-on")
            self.analyses += 1
            if "-process" in command:
                # It goes on with a stopped analysis, in a copy.
                assert "-import" not in command and project.name == "project-new" and (project.parent / "project").is_dir()
                assert not (project / "spt-verbose.lock").exists()
                (project / "went-on").write_bytes(b"")
                if self.dies_going_on:
                    return 1
                Path(cfg["step"]).write_text(json.dumps({"step": "save", "ran_ms": {"Stack": 500, "ASCII Strings": 70}}))
                status.write_text("analyzed false\n")
                if not self.unsaved_going_on:
                    with (project.parent / "logs/analyzeHeadless.log").open("ab") as log:
                        log.write(b"INFO  REPORT: Save succeeded for processed file: /sample (HeadlessAnalyzer)\n")
                return 0
            assert "-import" in command and not any(project.iterdir())
            Path(cfg["step"]).write_text(json.dumps({"step": "save", "ran_ms": {"Stack": 4000}}))
            if self.analysis_crash:
                self.analysis_crash = False
                (project / "spt-verbose.lock").write_bytes(b"")
                return
            # Ghidra creates the project files first, runs the script, and saves the program last.
            (project / (ve.PROJECT_NAME + ".gpr")).write_bytes(b"")
            (project / (ve.PROJECT_NAME + ".rep")).mkdir()
            status.write_text(f"analyzed {self.cut or ('true' if self.analysis_timed_out else 'false')}\n")
            if self.save_fails:
                self.save_fails = False
                return 1
            return 0
        if cfg["mode"] == "changes":
            return self.repair(command, cfg)
        assert cfg["mode"] == "export" and "-import" not in command
        assert {"-process", "-noanalysis", "-readOnly"} <= set(command)
        assert (project / (ve.PROJECT_NAME + ".gpr")).is_file() and not (project / "spt-verbose.lock").exists()
        owner = project / (ve.PROJECT_NAME + ".rep") / "project.prp"
        # The export runs as another user than the login, and Ghidra opens a project only for its owner.
        assert not self.copies or 'VALUE="reader"' in owner.read_text()
        if self.program_missing:
            # -process finds no saved program, so the script never runs.
            self.program_missing = False
            return 0
        out = Path(cfg["output"])
        (out / "records").mkdir(exist_ok=True)
        kinds = cfg["kinds"].split(",")
        only = {tuple(cfg[f"only.{n}"].split("\t")) for n in range(int(cfg["only"]))}
        wanted = {kind: [index for index in range(self.items[kind]) if not only or (kind, f"{kind}:{index:08x}") in only]
                  for kind in kinds}
        every = int(cfg["checkpoint_every"])
        # Like the script: kind, id, name and a content summary of every item.
        checksum = hashlib.sha256(self.fingerprint_salt.encode())
        for kind in kinds:
            for index in range(self.items[kind]):
                checksum.update(f"{kind}\t{kind}:{index:08x}\t{kind}_{index}\tsummary\n".encode())
        fingerprint = checksum.hexdigest()
        if only and cfg["only.fingerprint"] != fingerprint:
            status.write_text("mismatch\n")
            return
        if self.original is not None and cfg["original"]:
            Path(cfg["original"]).write_bytes(self.original)
        self.asked = only
        self.exports += 1
        if self.exports == self.stops:
            raise ve.ExportError("STOPPED", "stopped by a signal; rerun with --resume to continue")
        if self.exports == self.dies:
            return 1
        totals = {kind: len(wanted[kind]) for kind in kinds}
        done = {kind: 0 for kind in kinds}
        parts, start_kind, start_index = [], 0, 0
        sequence = int(cfg["sequence"])
        runs = json.loads(cfg["runs"])

        def checkpoint(next_kind, next_index, state):
            nonlocal sequence
            sequence += 1
            listed = [{**p, "sha256": hashlib.sha256((out / p["path"]).read_bytes()).hexdigest()} for p in parts]
            data = {
                "format": ve.CHECKPOINT_FORMAT, "export_format": ve.FORMAT, "identity": json.loads(cfg["identity"]),
                "identity_sha256": cfg["identity_sha256"], "fingerprint": fingerprint, "kinds": kinds,
                "totals": totals, "done": dict(done), "next": {"kind": next_kind, "index": next_index},
                "parts": listed, "state": state, "stop_reason": "total_limit" if state == "stopped" else None,
                "sequence": sequence, "runs": runs, "analysis": json.loads(cfg["analysis"]),
                "program": {"name": "sample", "sha256": self.noted, "format": "ELF",
                            "language": "x86:LE:64:default", "compiler": "gcc", "processor": "x86",
                            "image_base": "00400000", "function_count": totals.get("function", 0),
                            "analysis_timed_out": cfg["analysis_timed_out"] == "true",
                            "tools": {"ghidra": "12.2", "java": "25"}, **({} if self.debug_info_used is None else {"debug_info_used": self.debug_info_used})},
                "updated": "2026-01-01T00:00:00Z",
            }
            (out / "checkpoint.json").write_text(json.dumps(data))

        if cfg["resume"] == "true":
            if cfg["resume.fingerprint"] != fingerprint:
                status.write_text("mismatch\n")
                return
            start_kind = kinds.index(cfg["resume.kind"]) if cfg["resume.kind"] else len(kinds)
            start_index = int(cfg["resume.index"])
            done.update({kind: int(cfg.get("resume.done." + kind, 0)) for kind in kinds})
            for n in range(int(cfg["resume.parts"])):
                part = {key: cfg[f"resume.part.{n}.{key}"] for key in ("path", "kind", "records", "bytes")}
                part["records"], part["bytes"] = int(part["records"]), int(part["bytes"])
                data = (out / part["path"]).read_bytes()
                assert len(data) == part["bytes"]
                assert hashlib.sha256(data).hexdigest() == cfg[f"resume.part.{n}.sha256"]
                parts.append(part)
        else:
            checkpoint(kinds[0], 0, "running")

        written = 0
        for k in range(start_kind, len(kinds)):
            kind = kinds[k]
            since = 0
            for index in wanted[kind][start_index if k == start_kind else 0:]:
                if self.stop_at == (kind, index):
                    checkpoint(kind, index, "stopped")
                    status.write_text("stopped\n")
                    self.stop_at = None
                    return
                if not parts or parts[-1]["kind"] != kind:
                    parts.append({"path": f"records/{kind}-00001.jsonl", "kind": kind, "records": 0, "bytes": 0})
                row = record(kind, index)
                if kind == "function" and index in self.blank:
                    row["disassembly"] = [{**row["disassembly"][0], "address": f"{0x401000 + n:08x}"} for n in range(40)]
                if kind == "function" and index in self.undecompiled:
                    row["decompiled"] = {"c": None, "signature": None, "error": "Low-level Error: bad data"}
                if kind == "function" and index in self.undecompiled | self.blank:
                    row["decompiled"] |= self.tried
                if kind == "function" and index in self.hurried:
                    row["decompiled"]["limit_seconds"] = int(cfg["function_ms"]) / 1000
                if kind == "function" and (index in self.slow or int(cfg["function_ms"]) < 1000 * self.needs.get(index, 0)):
                    row = {**{key: row[key] for key in ("format", "kind", "id", "name")}, "status": "timed_out",
                           "stage": "decompile", "limit_seconds": int(cfg["function_ms"]) / 1000}
                line = ve.canonical(row) + b"\n"
                with (out / parts[-1]["path"]).open("ab") as stream:
                    stream.write(line)
                parts[-1]["records"] += 1
                parts[-1]["bytes"] += len(line)
                done[kind] += 1
                written += 1
                since += 1
                if self.crash_after is not None and written == self.crash_after:
                    if self.torn:
                        with (out / parts[-1]["path"]).open("ab") as stream:
                            stream.write(b'{"format":"spt.ghidra-')
                    # A killed Ghidra leaves its project lock behind.
                    (project / "spt-verbose.lock").write_bytes(b"")
                    self.crash_after = None
                    return
                if since >= every:
                    last = index + 1 == self.items[kind]
                    nxt = (kinds[k + 1] if k + 1 < len(kinds) else None) if last else kind
                    checkpoint(nxt, 0 if last else index + 1, "running")
                    since = 0
            checkpoint(kinds[k + 1] if k + 1 < len(kinds) else None, 0, "running")
        checkpoint(None, 0, "complete")
        if self.finder_ends and ve.local_batch.FIND_SCRIPT.name in command:
            Path(command[command.index(ve.local_batch.FIND_SCRIPT.name) + 1]).write_text("2\n")
        status.write_text("complete\n")


    def repair(self, command, cfg):
        """The one launch that adds to the saved program what the analysis left out."""
        assert "-process" in command and "-noanalysis" in command and not {"-readOnly", "-import"} & set(command)
        scripts = [command[index + 1] for index, word in enumerate(command) if word == "-postScript"]
        assert scripts == ["SptFindFunctions.java", "SptRepairSwitches.java", "SptVerboseExport.java"]
        at = command.index("SptRepairSwitches.java")
        self.repairs.append({"budget": command[at + 2], "each": command[at + 4], "limit_ms": cfg["limit_ms"], "before": Path(cfg["status"]).read_text()})
        # Nothing of this may hold up or cost an export, so it works on a copy of the saved program.
        project = Path(command[1])
        assert "project" not in cfg and project.name == "project-new" and (project.parent / "project").is_dir()
        (project / "changed").write_bytes(b"")
        if self.repair_fails:
            return 1
        Path(command[at + 3]).write_text(f"{self.switches}\n")
        with (project.parent / "logs/analyzeHeadless.log").open("ab") as log:
            log.write(self.repair_log)
        if self.changes_cut:
            Path(cfg["status"]).write_text("analyzed true\n")
        return 0


class FakeChild:
    def __init__(self, command, script):
        self.pid = 4321
        self.command = command
        self.code = script(command) or 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def wait(self, timeout=None):
        return self.code


class FakeCheck(FakeChild):
    """check-export on the finished export, in this process because that is faster."""

    def __init__(self, command, stdout, script):
        output = Path(command[-2])
        assert command[-1] == "--report"
        told = beat(output, "running")
        assert told["phase"] == "checking" and told["progress"]["name"] == "verdict"
        assert (output / "manifest.json").exists() and not (output / "check.json").exists()
        self.command, self.stdout, self.script = command, stdout, script
        self.script.checks += 1

    def wait(self, timeout=None):
        return self.script.check(self)

    def kill(self):
        self.script.killed += 1

    def answer(self):
        try:
            report = export_check.check(Path(self.command[-2]), json_only="--json-only" in self.command)
        except export_check.CheckError:
            return 1
        self.stdout.write(json.dumps(report).encode())
        self.stdout.flush()
        return 0


class FakeSave(FakeChild):
    """The writer of the SQLite file, in this process too."""

    def __init__(self, command, options, script):
        self.command, self.options, self.script = command, options, script
        self.output = Path(command[-2])
        told = answers.check(json.loads((self.output / "heartbeat.json").read_bytes()))
        assert told["data"]["phase"] == "checking" and told["data"]["progress"]["name"] == "sqlite"
        assert options["env"]["SQLITE_TMPDIR"] == str(self.output)
        script.saves += 1

    def wait(self, timeout=None):
        return self.script.save(self)

    def kill(self):
        self.script.killed += 1

    def answer(self):
        said, wrong = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(wrong):
            code = ghidra_sqlite.main(self.command[self.command.index("save"):])
        for stream, text in ((self.options["stdout"], said), (self.options["stderr"], wrong)):
            stream.write(text.getvalue().encode())
            stream.flush()
        return code


@pytest.fixture
def env(tmp_path, monkeypatch):
    for var in ("GHIDRA_SERVER_HOST", "SPT_GHIDRA_CONFIG", "SPT_GHIDRA_SERVER_CONFIG"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(runtime, "build_id", lambda: BUILD)
    script = FakeScript({"memory": 2, "data_type": 3, "string": 4, "function": 7, "global": 2, "global_fields": 2})
    commands, environments = [], []

    popen_, script.no_room = ve.subprocess.Popen, False

    def popen(command, **options):
        if command[0] == "sync":
            return popen_(["true"], **{**options, "env": None})
        if "commands.ghidra_reader.check_page" in command:
            return FakeCheck(command, options["stdout"], script)
        if "commands.ghidra_sqlite" in command:
            return FakeSave(command, options, script)
        if command[0] == "cp":
            assert command[1:3] == ["-R", "-P"]
            if script.no_room:
                command = ["sh", "-c", 'mkdir "$1" && exit 1', "sh", command[-1]]
            return popen_(command, **{**options, "env": None})
        # Most tests are about the other launches.
        if "SptRepairSwitches.java" not in command:
            commands.append(command)
        environments.append(options["env"])
        assert options["env"]["PATH"].startswith("/opt/jdk/bin") and "GHIDRA_SERVER_HOST" not in options["env"]
        return FakeChild(command, script)

    monkeypatch.setattr(ve.subprocess, "Popen", popen)
    binary = tmp_path / "sample"
    binary.write_bytes(DATA)
    (tmp_path / "scratch").mkdir()
    return SimpleNamespace(tmp=tmp_path, script=script, commands=commands, binary=binary,
                           environments=environments)


def args(env, name="export", **overrides):
    values = dict(file=env.binary, output=env.tmp / name, resume=False, fill_gaps=False, retry_slow=False, kinds="all", function_seconds=120.0,
                  total_seconds=ve.DEFAULT_TOTAL_SECONDS, checkpoint_every=2, heartbeat_seconds=30, part_mib=64,
                  analysis_seconds=3600, max_file_mib=0, cores="2", no_analysis=False, export_now=False,
                  scratch_dir=env.tmp / "scratch", stall_function=None, heap_mb=None, no_sqlite=False, backend_log=None, repository=None, path=None,
                  revision=None, local_project=None)
    values.update(overrides)
    return SimpleNamespace(**values)


def expected_identity(kinds=ve.ORDER):
    return ve.identity(program={"sha256": hashlib.sha256(DATA).hexdigest(), "size": len(DATA)}, kinds=kinds,
                       function_seconds=120.0, analysis=True, analysis_seconds=3600, build_sha256=BUILD,
                       ghidra=ve._ghidra_version(), reader_candidate=ve.candidate())


def beat(root, status=None):
    """What the last heartbeat says. `status` is the one that it must have."""
    told = answers.check(json.loads((root / "heartbeat.json").read_bytes()))
    ends = {"finished": ("ok", "partial"), "stopped": ("error",), "failed": ("error",)}
    assert told["data_schema"] == "spt.program-progress/1" and told["status"] in ends.get(told["data"]["phase"], ("running",))
    assert status in (None, told["status"])
    return told["data"]


def records(root):
    manifest = json.loads((root / "manifest.json").read_bytes())
    joined = {}
    for part in manifest["parts"]:
        joined[part["kind"]] = joined.get(part["kind"], b"") + (root / part["path"]).read_bytes()
    return manifest, joined


def snapshot(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


# ---- Options and identity -------------------------------------------------------------------------


def test_kinds_filter_keeps_a_fixed_order():
    assert ve.parse_kinds("all") == ("memory", "data_type", "string", "global", "global_fields", "function")
    assert ve.parse_kinds("globals") == ("global", "global_fields")
    assert ve.parse_kinds("functions") == ("function",)
    assert ve.parse_kinds("functions,strings") == ve.parse_kinds("strings, functions") == ("string", "function")
    for bad in ("", "functions,", "structs", "all,functions"):
        with pytest.raises(ve.ExportError) as exc:
            ve.parse_kinds(bad)
        assert exc.value.code == "INVALID_ARGUMENTS"


def test_defaults_allow_an_unattended_run_of_many_days():
    parser = argparse.ArgumentParser()
    ve.arguments(parser.add_subparsers(dest="task"))
    parsed = parser.parse_args(["export-verbose", "/sample/x", "--output", "/artifacts/x"])
    assert parsed.total_seconds == parsed.analysis_seconds == 0
    assert parsed.kinds == "all" and parsed.function_seconds == 120 and parsed.checkpoint_every == 100
    assert parsed.resume is False and parsed.stall_function is None
    assert ve.check_options(parsed) == ve.ORDER


def test_without_a_limit_nothing_ends_a_long_analysis_or_export(env, monkeypatch, capfd):
    real, deadlines = ve._run_ghidra, []

    def run(*a, hard_deadline=None, **k):
        deadlines.append(hard_deadline)
        return real(*a, hard_deadline=hard_deadline, **k)

    monkeypatch.setattr(ve, "_run_ghidra", run)
    ve.run(args(env, total_seconds=0, analysis_seconds=0))
    assert deadlines == [None, None, None, None, None]
    beats = [json.loads(line)["data"]["progress"] for line in capfd.readouterr().err.splitlines()]
    assert all(step["part_limit_seconds"] is None for step in beats if step)
    manifest, _ = records(env.tmp / "export")
    assert manifest["analysis"]["cut_by"] is None and manifest["identity"]["analysis_seconds"] == 0


def test_an_analysis_cut_for_lack_of_memory_is_kept_and_told(env):
    env.script.cut = "memory"
    result = ve.run(args(env))
    manifest, _ = records(env.tmp / "export")
    assert manifest["analysis"]["cut_by"] == "memory" == manifest["runs"][0]["analysis"]["cut_by"]
    assert manifest["analysis"]["timed_out"] and manifest["program"]["analysis_timed_out"] and result["analysis_timed_out"]
    assert "almost no memory left" in ve.summary(result) and "--heap-mb" in ve.summary(result)


@pytest.mark.parametrize("option,value", [
    ("function_seconds", 0.5), ("total_seconds", 59), ("total_seconds", ve.MAX_TOTAL_SECONDS + 1),
    ("checkpoint_every", 0), ("heartbeat_seconds", 0), ("part_mib", 0), ("stall_function", " main"),
    ("analysis_seconds", 9), ("analysis_seconds", ve.MAX_ANALYSIS_SECONDS + 1), ("heap_mb", 511), ("heap_mb", ve.MAX_HEAP_MB + 1),
])
def test_out_of_range_options_are_refused(env, option, value):
    with pytest.raises(ve.ExportError) as exc:
        ve.check_options(args(env, **{option: value}))
    assert exc.value.code == "INVALID_ARGUMENTS"


def test_identity_covers_content_but_not_budgets():
    program = {"sha256": "a" * 64, "size": 10}
    base = dict(program=program, kinds=ve.ORDER, function_seconds=120, analysis=True, analysis_seconds=3600,
                build_sha256=BUILD, ghidra="12.2", reader_candidate=ve.candidate())
    first = ve.identity(**base)
    assert first["format"] == ve.FORMAT and ve.identity_sha256(first) == ve.identity_sha256(ve.identity(**base))
    for change in ({"program": {"sha256": "c" * 64, "size": 10}}, {"kinds": ("function",)},
                   {"function_seconds": 60}, {"analysis": False}, {"analysis_seconds": 60},
                   {"build_sha256": "d" * 64}, {"ghidra": "12.3"}, {"reader_candidate": "another-candidate"}):
        assert ve.identity_sha256(ve.identity(**{**base, **change})) != ve.identity_sha256(first)
    declared = json.loads(Path(cli.__file__).with_name("compatibility.json").read_bytes())["candidate"]
    assert ve.candidate() == declared and expected_identity()["reader"]["candidate"] == declared
    Draft7Validator({"$ref": "#/definitions/identity",
                     "definitions": json.loads(ve.MANIFEST_SCHEMA.read_bytes())["definitions"]}).validate(first)


def test_properties_are_ascii_and_round_trip(tmp_path):
    values = {"plain": "a", "tricky": "x=y:z #!\\ end\n\tnext", "wide": "caf\u00e9 \U0001f600"}
    path = tmp_path / "x.properties"
    path.write_bytes(ve._properties(values))
    assert path.read_bytes().isascii()
    assert load_properties(path) == values


# ---- Full runs, checkpoints and resume -----------------------------------------------------------


def test_uninterrupted_export_writes_a_valid_manifest(env):
    result = ve.run(args(env))
    root = env.tmp / "export"
    manifest, joined = records(root)
    assert result["state"] == "complete" and result["runs"] == 1
    assert result["manifest_sha256"] == hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest()
    Draft7Validator(json.loads(ve.MANIFEST_SCHEMA.read_bytes())).validate(manifest)
    assert manifest["counts"]["function"] == {"total": 7, "complete": 7, "timed_out": 0, "error": 0}
    assert manifest["kinds"] == list(ve.ORDER) and manifest["identity"]["reader"]["build_sha256"] == BUILD
    assert manifest["program"]["sha256"] == hashlib.sha256(DATA).hexdigest()
    assert sorted(joined) == sorted(ve.ORDER)
    assert root.stat().st_mode & 0o077 == 0
    assert manifest["tools"]["reader_candidate"] == ve.candidate() and manifest["analysis"]["timed_out"] is False
    assert manifest["runs"][0]["analysis"]["timed_out"] is False
    # One launch imports and analyzes into the kept project, the next reads it; done, the project goes.
    analysis, export = env.commands
    assert analysis[0] == export[0] == "/opt/ghidra/support/analyzeHeadless"
    assert analysis[1] == export[1] == str(root / "project") and "-import" in analysis
    assert export[export.index("-process") + 1] == "sample"
    for command in env.commands:
        scripts = [command[index + 1] for index, word in enumerate(command) if word == "-postScript"]
        # An export of an older reader has no added functions in its saved program, so the last launch still adds them.
        assert scripts == ["SptFindFunctions.java"] * ("-process" in command) + ["SptVerboseExport.java"]
    assert not (root / "project").exists()
    heartbeat = beat(root)
    assert heartbeat["phase"] == "finished" and heartbeat["progress"] is None


@pytest.mark.parametrize("crash_after,torn", [(5, False), (9, True), (16, True)])
def test_kill_and_resume_gives_the_same_records(env, crash_after, torn):
    ve.run(args(env, name="reference"))
    env.script.crash_after, env.script.torn = crash_after, torn
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, name="killed"))
    assert exc.value.code == "EXPORT_FAILED"
    root = env.tmp / "killed"
    assert not (root / "manifest.json").exists()
    checkpoint = json.loads((root / "checkpoint.json").read_bytes())
    assert checkpoint["state"] == "running" and beat(root)["phase"] == "failed"
    assert env.script.analyses == 2
    result = ve.run(args(env, name="killed", resume=True))
    assert result["state"] == "complete" and result["runs"] == 2
    # The resume read the saved analysis instead of analyzing again.
    assert env.script.analyses == 2
    reference, expected = records(env.tmp / "reference")
    resumed, actual = records(root)
    assert actual == expected
    assert resumed["runs"][1]["resumed_from"] == checkpoint["next"]
    assert resumed["runs"][0]["analysis"] is not None and resumed["runs"][1]["analysis"] is None


def test_resume_truncates_records_written_after_the_checkpoint(env):
    # Memory 2, data types 3, strings 4, globals 2 and their fields 2 come first. The kill lands on the fourth function,
    # two records after the last checkpoint, and leaves half a record behind.
    env.script.crash_after, env.script.torn = 17, True
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    root = env.tmp / "export"
    checkpoint = ve.load_checkpoint(root)
    last = checkpoint["parts"][-1]
    assert last["kind"] == "function" and last["records"] == 2
    assert (root / last["path"]).stat().st_size > last["bytes"]
    (root / "records" / "function-00002.jsonl").write_bytes(b"stray\n")
    ve.prepare_resume(root, expected_identity())
    assert (root / last["path"]).stat().st_size == last["bytes"]
    assert not (root / "records" / "function-00002.jsonl").exists()


@pytest.mark.parametrize("change,code", [
    ({"kinds": "functions"}, "CHECKPOINT_MISMATCH"),
    ({"no_analysis": True}, "CHECKPOINT_MISMATCH"),
    ({"binary": b"another program"}, "CHECKPOINT_MISMATCH"),
    ({"checkpoint_format": "spt.ghidra-verbose-checkpoint/2-draft"}, "CHECKPOINT_MISMATCH"),
    ({"export_format": "spt.ghidra-verbose/2-draft"}, "CHECKPOINT_MISMATCH"),
    ({"tamper": True}, "INVALID_CHECKPOINT"),
    ({"unknown_file": True}, "INVALID_CHECKPOINT"),
    ({"short": True}, "INVALID_CHECKPOINT"),
    ({"no_project": True}, "INVALID_CHECKPOINT"),
])
def test_resume_refuses_another_program_or_profile_without_changing_files(env, change, code):
    env.script.crash_after = 9
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    root = env.tmp / "export"
    overrides = {k: v for k, v in change.items()
                 if k in ("kinds", "no_analysis")}
    if "binary" in change:
        env.binary.write_bytes(change["binary"])
    if "no_project" in change:
        # Records exist, so analysis must not run again: a new analysis could differ.
        shutil.rmtree(root / "project")
    if "checkpoint_format" in change or "export_format" in change:
        data = json.loads((root / "checkpoint.json").read_bytes())
        data["format"] = change.get("checkpoint_format", data["format"])
        data["export_format"] = change.get("export_format", data["export_format"])
        (root / "checkpoint.json").write_text(json.dumps(data))
    part = root / json.loads((root / "checkpoint.json").read_bytes())["parts"][0]["path"]
    if "tamper" in change:
        data = bytearray(part.read_bytes())
        data[3] ^= 1
        part.write_bytes(bytes(data))
    if "unknown_file" in change:
        (root / "records" / "notes.txt").write_bytes(b"x")
    if "short" in change:
        part.write_bytes(part.read_bytes()[:-1])
    # Without the old heartbeat, a new beat with the same content would still show up.
    (root / "heartbeat.json").unlink()
    before = snapshot(root)
    launches = env.script.launches
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, resume=True, **overrides))
    assert exc.value.code == code
    assert snapshot(root) == before and env.script.launches == launches


@pytest.mark.parametrize("change", [{"function_seconds": 600.0}, {"analysis_seconds": 60}, {"build": "e" * 64}])
def test_a_resume_with_another_limit_or_build_keeps_the_analysis_and_the_records(env, monkeypatch, change):
    ve.run(args(env, "clean"))
    env.script.crash_after = 9
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    analyses, first = env.script.analyses, runtime.build_id()
    if "build" in change:
        monkeypatch.setattr(runtime, "build_id", lambda: change["build"])
    ve.run(args(env, resume=True, **{k: v for k, v in change.items() if k != "build"}))
    manifest, joined = records(env.tmp / "export")
    assert env.script.analyses == analyses and joined == records(env.tmp / "clean")[1]
    # The identity is the one of the first run. What another run had is in its entry.
    assert manifest["identity"]["reader"]["build_sha256"] == manifest["tools"]["build_sha256"] == first
    assert manifest["runs"][-1].get("reader", {}).get("build_sha256") == change.get("build")
    assert manifest["options"]["function_seconds"] == change.get("function_seconds", 120.0)


def test_a_cut_analysis_is_not_kept_silently_when_the_resume_asks_for_a_longer_one(env):
    env.script.crash_after = 9
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    path = env.tmp / "export/checkpoint.json"
    data = json.loads(path.read_bytes())
    data["analysis"].update(timed_out=True, cut_by="time")
    path.write_text(json.dumps(data))
    with pytest.raises(ve.ExportError, match="another --analysis-timeout"):
        ve.run(args(env, resume=True, analysis_seconds=60))


def test_a_changed_analysis_is_refused_by_the_script_fingerprint(env):
    env.script.crash_after = 6
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    root = env.tmp / "export"
    env.script.fingerprint_salt = "analysis found another function"
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, resume=True))
    assert exc.value.code == "CHECKPOINT_MISMATCH"
    assert not (root / "manifest.json").exists()


def test_total_limit_stops_cleanly_and_resumes(env):
    ve.run(args(env, name="reference"))
    env.script.stop_at = ("function", 3)
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, name="stopped"))
    assert exc.value.code == "TIME_LIMIT"
    root = env.tmp / "stopped"
    checkpoint = ve.load_checkpoint(root)
    assert checkpoint["state"] == "stopped" and checkpoint["stop_reason"] == "total_limit"
    assert checkpoint["next"] == {"kind": "function", "index": 3}
    ve.run(args(env, name="stopped", resume=True))
    assert records(root)[1] == records(env.tmp / "reference")[1]


def test_a_crash_during_analysis_leaves_a_resumable_export(env):
    ve.run(args(env, name="reference"))
    env.script.analysis_crash = True
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, name="early"))
    assert exc.value.code == "EXPORT_FAILED" and "resume" in exc.value.message
    root = env.tmp / "early"
    checkpoint = ve.load_checkpoint(root)
    assert checkpoint["state"] == "analysis" and checkpoint["parts"] == [] and checkpoint["identity"] == expected_identity()
    assert checkpoint["next"] == {"kind": "memory", "index": 0} and beat(root)["phase"] == "failed"
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, name="early"))
    assert exc.value.code == "TARGET_EXISTS"
    result = ve.run(args(env, name="early", resume=True))
    assert result["state"] == "complete" and env.script.analyses == 3
    manifest, joined = records(root)
    assert joined == records(env.tmp / "reference")[1]
    assert [run["analysis"] is None for run in manifest["runs"]] == [True, False]
    assert manifest["runs"][1]["resumed_from"] == {"kind": "memory", "index": 0}


@pytest.mark.parametrize("step", [0, 1])
def test_a_signal_in_either_step_reports_stopped_and_resumes(env, monkeypatch, step):
    ve.run(args(env, name="reference"))
    real, calls = ve._run_ghidra, []

    def interrupted(command, *a, **k):
        calls.append(command)
        if len(calls) == step + 1:
            raise ve.ExportError("STOPPED", "stopped by a signal; rerun with --resume to continue")
        return real(command, *a, **k)

    monkeypatch.setattr(ve, "_run_ghidra", interrupted)
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env))
    assert exc.value.code == "STOPPED"
    root = env.tmp / "export"
    assert beat(root)["phase"] == "stopped"
    assert ve.load_checkpoint(root)["state"] == ("analysis", "analyzed")[step]
    monkeypatch.setattr(ve, "_run_ghidra", real)
    ve.run(args(env, resume=True))
    assert records(root)[1] == records(env.tmp / "reference")[1]
    # One analysis for the reference and one for this export: once saved, a resume does not analyze again.
    assert env.script.analyses == 2


@pytest.fixture
def person_stops(env, monkeypatch):
    """A person who presses Ctrl+C in the first launch of the analysis. Then the script cuts it, and Ghidra saves it."""
    real = ve._run_ghidra

    def run(command, *a, watch, going=None, **k):
        if going is not None and env.script.cut == "stop":
            watch.stopping = True
        return real(command, *a, watch=watch, going=going, **k)

    monkeypatch.setattr(ve, "_run_ghidra", run)
    env.script.cut = "stop"
    with pytest.raises(ve.ExportError, match="--resume goes on with it, and --resume --export-now") as exc:
        ve.run(args(env))
    assert exc.value.code == "STOPPED"
    env.script.cut = None
    root = env.tmp / "export"
    kept = ve.load_checkpoint(root)
    assert kept["state"] == "analyzed" and kept["analysis"]["cut_by"] == "stop" and beat(root)["phase"] == "stopped"
    return root


def test_an_analysis_that_a_person_stopped_goes_on(env, person_stops):
    # Also with another limit for the analysis, since this run gets that far.
    result = ve.run(args(env, resume=True, analysis_seconds=7200))
    manifest = json.loads((person_stops / "manifest.json").read_bytes())
    assert manifest["analysis"]["cut_by"] is None and not result["analysis_timed_out"]
    assert manifest["analysis"]["steps_ms"] == {"Stack": 4500, "ASCII Strings": 70}
    assert manifest["identity"]["analysis_seconds"] == 7200
    assert env.script.analyses == 2 and len(env.script.repairs) == 1
    assert [run["analysis"] and run["analysis"]["cut_by"] for run in manifest["runs"]] == ["stop", None]
    ve.run(args(env, name="reference", analysis_seconds=7200))
    assert records(person_stops)[1] == records(env.tmp / "reference")[1]


@pytest.mark.parametrize("fault", ["dies_going_on", "unsaved_going_on"])
def test_a_failure_while_the_analysis_goes_on_keeps_the_stopped_one(env, person_stops, fault):
    # Ghidra can also exit 0 without saving, and then only its log says so.
    setattr(env.script, fault, True)
    with pytest.raises(ve.ExportError):
        ve.run(args(env, resume=True))
    kept = ve.load_checkpoint(person_stops)
    assert kept["state"] == "analyzed" and kept["analysis"]["cut_by"] == "stop"
    assert not (person_stops / "project/went-on").exists() and not (person_stops / "project-new").exists()
    setattr(env.script, fault, False)
    ve.run(args(env, resume=True))
    assert env.script.analyses == 3


@pytest.mark.parametrize("going_on", [False, True])
def test_a_stop_between_the_end_of_ghidra_and_the_checkpoint_loses_nothing(env, request, monkeypatch, going_on):
    """The signal comes while the reader looks at what Ghidra left. It is only noted, and ends the run after the checkpoint."""
    if going_on:
        request.getfixturevalue("person_stops")
    real = ve.analysis_cut

    def pressed(root):
        os.kill(os.getpid(), signal.SIGINT)
        return real(root)

    with monkeypatch.context() as patch:
        patch.setattr(ve, "analysis_cut", pressed)
        with pytest.raises(ve.ExportError, match="has ended and is saved") as exc:
            ve.run(args(env, resume=going_on))
    kept = ve.load_checkpoint(env.tmp / "export")
    assert exc.value.code == "STOPPED" and kept["state"] == "analyzed" and kept["analysis"]["cut_by"] is None
    ve.run(args(env, resume=True))
    assert env.script.analyses == 1 + going_on


def test_a_stopped_analysis_does_not_go_on_without_room_for_the_copy(env, person_stops):
    env.script.no_room = True
    with pytest.raises(ve.ExportError, match="could not be copied") as exc:
        ve.run(args(env, resume=True))
    assert exc.value.code == "OUTPUT_UNWRITABLE" and (person_stops / "project/spt-verbose.gpr").exists()


def test_a_stopped_analysis_can_be_exported_as_it_is(env, person_stops, capfd):
    result = ve.run(args(env, resume=True, export_now=True))
    manifest = json.loads((person_stops / "manifest.json").read_bytes())
    assert manifest["analysis"]["cut_by"] == "stop" and result["analysis_timed_out"] and env.script.analyses == 1
    assert "--export-now" in ve.summary(result)


def test_export_now_needs_a_stopped_analysis(env):
    with pytest.raises(ve.ExportError, match="--resume") as exc:
        ve.run(args(env, export_now=True))
    assert exc.value.code == "INVALID_ARGUMENTS" and not (env.tmp / "export").exists()
    env.script.stops = 1
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    kept = (env.tmp / "export/checkpoint.json").read_bytes()
    with pytest.raises(ve.ExportError, match="this export has none") as exc:
        ve.run(args(env, resume=True, export_now=True))
    assert exc.value.code == "INVALID_ARGUMENTS" and (env.tmp / "export/checkpoint.json").read_bytes() == kept


@pytest.mark.parametrize("second", ["none", "at once", "later"])
def test_the_first_stop_lets_ghidra_save_and_the_second_ends_it(tmp_path, monkeypatch, second):
    """With a real process, which ends by itself when the file is gone."""
    if second == "later":
        monkeypatch.setattr(ve, "SECOND_STOP_SECONDS", 0)
    going, watch = tmp_path / "going", ve.Watch(None, started=time.monotonic())
    saves = "sleep 30" if second == "later" else "sleep 0.5"
    send = threading.Thread(target=lambda: [
        (time.sleep(0.5), os.kill(os.getpid(), signal.SIGINT)) for _ in range(1 if second == "none" else 2)] if second != "at once" else [
        time.sleep(0.5), os.kill(os.getpid(), signal.SIGINT), time.sleep(0.05), os.kill(os.getpid(), signal.SIGINT)])
    send.start()
    began = time.monotonic()
    run = partial(ve._run_ghidra, ["sh", "-c", f'while [ -e "$0" ]; do sleep 0.05; done; {saves}', str(going)], None, tmp_path,
                  tmp_path / "log", watch=watch, phase="analysis", heartbeat_seconds=30, going=going)
    try:
        if second == "later":
            with pytest.raises(ve.ExportError, match="stopped by a signal"):
                run()
        else:
            assert run() == 0
        send.join()
    finally:
        watch.take_noted_stop()
    assert watch.stopping and not going.exists() and time.monotonic() - began < 10


def earlier_export(parent, name, *, program="sample", size=1000, seconds=600, steps=None, timed_out=False, runs=1):
    folder = parent / name
    folder.mkdir()
    (folder / "manifest.json").write_text(json.dumps({
        "analysis": {"timed_out": timed_out, "seconds": seconds, **({"steps_ms": steps} if steps else {})},
        "program": {"file_name": program, "size": size}, "identity": {"analysis": "enabled"}, "runs": [{"analysis": {"seconds": 1}}] * runs + [{"analysis": None}]}))
    return folder


def test_the_earlier_analysis_is_of_the_same_name_or_else_of_about_the_size(tmp_path):
    new = tmp_path / "new"
    assert earlier.find(new, "sample", 1000) is None
    earlier_export(tmp_path, "large", program="other", size=5000)
    earlier_export(tmp_path, "cut", timed_out=True)
    (tmp_path / "odd").mkdir()
    (tmp_path / "odd/manifest.json").write_text("[" * 100_000)
    assert earlier.find(new, "sample", 1000) is None
    earlier_export(tmp_path, "alike", program="other", size=1400)
    assert earlier.find(new, "sample", 1000)["export"] == "alike"
    earlier_export(tmp_path, "twice", runs=2)
    assert earlier.find(new, "sample", 1000)["export"] == "twice"
    earlier_export(tmp_path, "older", size=9000)
    assert earlier.find(new, "sample", 1000)["export"] == "older"


def test_the_time_left_comes_from_the_steps_of_the_earlier_analysis():
    before = {"seconds": 1000, "steps_ms": {"Disassemble": 100_000, "Stack": 300_000, "Strings": 600_000}}
    # Twice as slow as then: 200 s are used, and 600 and 1200 s are left.
    assert earlier.left(before, 200, {"Disassemble": 200_000}, ["Strings"], "Stack") == 1800
    # A step that was at it already takes less.
    assert earlier.left(before, 200, {"Disassemble": 100_000, "Strings": 100_000}, ["Strings"], "Stack") == 800
    # Without steps, as in an older export, only the total counts, and past it nobody knows.
    assert earlier.left({"seconds": 1000, "steps_ms": {}}, 400, {}, [], None) == 600
    assert earlier.left({"seconds": 1000, "steps_ms": {}}, 1400, {}, [], None) is None
    assert [earlier.about(seconds) for seconds in (20, 61, 1500, 3000, 10800)] == [
        "less than a minute", "about 1 minute", "about 25 minutes", "about 50 minutes", "about 3 hours"]


def test_the_heartbeat_says_what_is_known_of_the_whole_analysis(tmp_path):
    watch = ve.Watch(None, started=time.monotonic())
    watch.live = tmp_path / "step.json"
    watch.before = {"export": "old", "program": "sample", "same_name": True, "seconds": 90, "steps_ms": {}}
    watch.live.write_text(json.dumps({"step": "analyze", "task": "Stack", "ran_ms": {"Disassemble": 9000, "Strings": 10}, "waiting": ["Strings", "Demangler"]}))
    step = watch.beat("analysis")["step"]
    whole = step["analysis"]
    assert (whole["steps_ran"], whole["steps_waiting"], step["stopping"]) == (1, 2, False)
    assert whole["slowest"] == [{"name": "Disassemble", "seconds": 9}]
    assert whole["estimate"]["seconds"] == 90 and 80 < whole["estimate"]["seconds_left"] <= 90
    # Ghidra is another program. Whatever it says must not end the run.
    watch.live.write_text(json.dumps({"step": "analyze", "task": "Stack", "ran_ms": [1], "waiting": {"a": 1}}))
    assert "analysis" not in watch.beat("analysis")["step"]


def test_an_analysis_that_ghidra_cannot_open_once_is_kept(env):
    env.script.program_missing = True
    with pytest.raises(ve.ExportError, match="which is kept") as exc:
        ve.run(args(env))
    assert exc.value.code == "EXPORT_FAILED" and "resume" in exc.value.message
    assert ve.load_checkpoint(env.tmp / "export")["state"] == "analyzed"
    ve.run(args(env, resume=True))
    assert env.script.analyses == 1


def test_an_unsaved_analysis_is_analyzed_again(env):
    ve.run(args(env, name="reference"))
    env.script.save_fails = True
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env))
    assert exc.value.code == "EXPORT_FAILED" and "resume" in exc.value.message
    root = env.tmp / "export"
    checkpoint = ve.load_checkpoint(root)
    # No record exists yet, so the export goes back to analysis rather than trust the project.
    assert checkpoint["state"] == "analysis" and checkpoint["analysis"] is None
    assert all(run["analysis"] is None for run in checkpoint["runs"])
    ve.run(args(env, resume=True))
    assert records(root)[1] == records(env.tmp / "reference")[1] and env.script.analyses == 3


def test_a_cut_analysis_is_recorded_once_for_every_run(env):
    env.script.analysis_timed_out = True
    env.script.crash_after = 4
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    result = ve.run(args(env, resume=True))
    manifest = json.loads((env.tmp / "export" / "manifest.json").read_bytes())
    assert result["analysis_timed_out"] is True and manifest["program"]["analysis_timed_out"] is True
    assert manifest["analysis"]["timed_out"] is True and env.script.analyses == 1
    assert [run["analysis"] and run["analysis"]["timed_out"] for run in manifest["runs"]] == [True, None]


def test_decompile_failures_are_listed_and_each_run_keeps_its_options(env):
    env.script.undecompiled = {2}
    env.script.crash_after = 12
    with pytest.raises(ve.ExportError):
        ve.run(args(env, stall_function="main"))
    result = ve.run(args(env, resume=True))
    manifest = json.loads((env.tmp / "export" / "manifest.json").read_bytes())
    assert result["decompile_errors"] == 1 and result["errors"] == 0 and result["analysis_timed_out"] is False
    assert manifest["decompile_errors"] == [{"id": "function:00000002", "name": "function_2",
                                             "error": "Low-level Error: bad data"}]
    assert manifest["counts"]["function"]["complete"] == 7
    assert [run["options"]["stall_function"] for run in manifest["runs"]] == ["main", None]
    assert manifest["options"]["stall_function"] is None


def test_complete_checkpoint_without_manifest_only_finishes(env):
    ve.run(args(env))
    root = env.tmp / "export"
    (root / "manifest.json").unlink()
    launches = env.script.launches
    result = ve.run(args(env, resume=True))
    assert result["state"] == "complete" and env.script.launches == launches


def test_existing_and_finished_outputs_are_protected(env):
    ve.run(args(env))
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env))
    assert exc.value.code == "TARGET_EXISTS"
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, resume=True))
    assert exc.value.code == "ALREADY_COMPLETE"
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, name="never-started", resume=True))
    assert exc.value.code == "INVALID_CHECKPOINT"
    # Stopped between creating the directory and the first checkpoint: nothing to keep, so start.
    (env.tmp / "empty").mkdir(mode=0o700)
    assert ve.run(args(env, name="empty", resume=True))["state"] == "complete"


def test_filter_exports_only_the_selected_kinds(env):
    ve.run(args(env, kinds="strings,functions"))
    manifest, joined = records(env.tmp / "export")
    assert manifest["kinds"] == ["string", "function"] and sorted(joined) == ["function", "string"]
    assert manifest["identity"]["kinds"] == ["string", "function"]


def spoil(root, kind, change, number=0):
    """Change a record of a finished export behind its back, and let the checkpoint agree. Only the check is left to do."""
    (root / "manifest.json").unlink()
    checkpoint = json.loads((root / "checkpoint.json").read_bytes())
    part = next(part for part in checkpoint["parts"] if part["kind"] == kind)
    path = root / part["path"]
    lines = path.read_bytes().splitlines(keepends=True)
    bad = json.loads(lines[number])
    change(bad)
    lines[number] = ve.canonical(bad) + b"\n"
    path.write_bytes(b"".join(lines))
    part["bytes"] = path.stat().st_size
    part["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    (root / "checkpoint.json").write_text(json.dumps(checkpoint))
    return lines[number]


def test_finalize_rejects_a_record_that_names_no_item(env):
    ve.run(args(env))
    spoil(env.tmp / "export", "memory", lambda record: record.pop("id"))
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, resume=True))
    assert exc.value.code == "INVALID_EXPORT"


@pytest.mark.parametrize("cores", ["1", "2"])
def test_a_record_outside_the_schema_costs_only_itself(env, monkeypatch, cores):
    monkeypatch.setattr(ve, "CHUNK_BYTES", 16)
    env.script.slow = {4}
    ve.run(args(env))
    root = env.tmp / "export"
    _, before = records(root)
    # What Ghidra 12.2 gave for a function of SQLite: Java has no positive number for its lowest one.
    line = spoil(root, "function", lambda record: record["memory"]["accesses"][0].update(steps=[-2**63]), 2)
    result = ve.run(args(env, resume=True, cores=cores))
    manifest, after = records(root)
    assert result["errors"] == 1 and "Failed: function_2." in ve.summary(result)
    assert manifest["errors"] == [{"kind": "function", "id": "function:00000002", "name": "function_2", "stage": "check",
                                   "type": "InvalidRecord"}]
    lines, old = after["function"].splitlines(), before["function"].splitlines()
    assert lines[:2] + lines[3:] == old[:2] + old[3:]
    assert "memory/accesses/0/steps/0" in json.loads(lines[2])["error"]["message"]
    assert (root / "logs/invalid-records.jsonl").read_bytes() == line
    assert [path.name for path in (root / "records").glob("function*")] == ["function-00002.jsonl"]
    assert ve.load_checkpoint(root)["parts"] == manifest["parts"]
    env.script.slow = set()
    assert refill(env)["fill_gaps"] is None
    ve.run(args(env, "clean"))
    assert records(root)[1] == records(env.tmp / "clean")[1]


def test_a_checker_process_that_is_still_ending_does_not_block_the_next_run(tmp_path):
    ending, alive = os.pipe()
    with ve._locked(tmp_path):
        child = os.fork()
        if not child:
            os.close(alive)
            os.read(ending, 1)  # until the test closes its end
            os._exit(0)
        with pytest.raises(ve.ExportError, match="another run is using"), ve._locked(tmp_path):
            pass
    try:
        with ve._locked(tmp_path):
            pass
    finally:
        os.close(alive)
        os.close(ending)
        os.waitpid(child, 0)


@pytest.mark.parametrize("make", [os.symlink, os.link])
def test_the_log_of_invalid_records_is_never_a_file_elsewhere(env, make):
    ve.run(args(env))
    root, outside = env.tmp / "export", env.tmp / "outside"
    outside.write_text("mine")
    spoil(root, "function", lambda record: record.update(body_size=-1))
    make(outside, root / "logs/invalid-records.jsonl")
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, resume=True))
    assert exc.value.code == "INVALID_CHECKPOINT" and outside.read_text() == "mine"


def test_an_invalid_new_record_does_not_replace_an_old_one(env, monkeypatch):
    with_gaps(env)
    real = ve.canonical

    def canonical(value):
        if isinstance(value, dict) and value.get("id") == "function:00000002" and "body_size" in value:
            value = {**value, "body_size": -1}
        return real(value)

    with monkeypatch.context() as patch:
        patch.setattr(ve, "canonical", canonical)
        result = refill(env)
    manifest, _ = records(env.tmp / "export")
    assert result["decompile_errors"] == 1 and manifest["runs"][-1]["gaps"]["filled"] == 2
    assert result["errors"] == result["timeouts"] == 0


@pytest.mark.parametrize("field", ["totals", "done"])
def test_finalize_refuses_counts_that_disagree_with_the_records(env, field):
    ve.run(args(env))
    root = env.tmp / "export"
    (root / "manifest.json").unlink()
    checkpoint = json.loads((root / "checkpoint.json").read_bytes())
    checkpoint[field]["function"] += 1
    (root / "checkpoint.json").write_text(json.dumps(checkpoint))
    with pytest.raises(ve.ExportError) as exc:
        ve.finalize(root, expected=expected_identity(), options={}, program={})
    assert exc.value.code == "INVALID_EXPORT" and "function records" in exc.value.message
    assert not (root / "manifest.json").exists()


def test_finalize_keeps_the_heartbeat_going_while_it_checks(env, monkeypatch):
    env.script.crash_after = 16
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    beats, steps = [], []
    real = ve.finalize
    monkeypatch.setattr(ve, "finalize", lambda *a, **k: real(*a, **{**k, "beat_seconds": 0}))
    real_beat = ve.Watch.beat

    def record_beat(self, phase, **k):
        beat = real_beat(self, phase, **k)
        beats.append((phase, k.get("progress")))
        steps.append(beat["step"])
        return beat

    monkeypatch.setattr(ve.Watch, "beat", record_beat)
    ve.run(args(env, resume=True))
    checking = [progress for phase, progress in beats if phase == "checking"]
    # One beat as checking starts, one per record here, and more while the uses of the globals are joined.
    assert checking[0] == {"checked": 0, "records": None}
    assert [p["checked"] for p in checking[1:21]] == list(range(1, 21))
    # The comparison with the program's own tables and the SQLite file count apart from this, and a site still finds the same fields.
    assert [checking.pop() for _ in range(2)] == [{"checked": 20, "records": 20}] * 2
    assert len(checking) > 21 and {p["checked"] for p in checking[21:]} == {20}
    assert all(p["records"] == 20 for p in checking[1:]) and beats[-1][0] == "finished" and steps[-1] is None
    steps = [step for step in steps if step and step["part"] == 3]
    assert [s["done"] for s in steps[1:21]] == list(range(1, 21)) and steps[20]["percent"] == 100
    assert steps[20]["text"] == "20 of 20 records (100%)"
    # The uses follow, function by function.
    assert list(dict.fromkeys(step["name"] for step in steps)) == ["check", "global_access", "pointer_access", "verdict", "sqlite"]
    assert [(s["done"], s["total"]) for s in steps if s["name"] == "pointer_access" and s["total"]] == [(n, 7) for n in range(7)]


PASSWORD = "not a real password"
SELECTION = {"repository": "Weather", "path": "/products/v1/tempera*ture", "revision": 3}


@pytest.fixture
def server(env, monkeypatch):
    env.settings = server_config.Settings(id="weather-lab", host="ghidra.example.invalid", port=13100,
                                          username="viewer", password=PASSWORD, ca=env.tmp / "ca.crt")
    monkeypatch.setattr(server_config, "load", lambda: env.settings)
    return env


def saved(env, name="export", **overrides):
    return args(env, name, **{"file": None, **SELECTION, **overrides})


def test_a_saved_program_is_copied_once_and_exported_without_analysis(server):
    result = ve.run(saved(server))
    assert result["state"] == "complete" and server.script.analyses == 0 and len(server.script.copies) == 1
    manifest, _ = records(server.tmp / "export")
    source = {"server": "weather-lab", "repository": "Weather", "program_path": SELECTION["path"], "revision": 3}
    assert manifest["source"] == source and manifest["identity"]["program"] == {"source": source}
    assert manifest["identity"]["analysis"] == manifest["options"]["analysis"] == "saved"
    # The server does not hold the binary. The digest is the one that Ghidra noted at the import.
    assert manifest["program"]["size"] is None and manifest["program"]["file_name"] == "tempera*ture"
    assert manifest["program"]["sha256"] == hashlib.sha256(DATA).hexdigest()
    copy_, export = server.commands
    # A * in a name is a pattern to -process, so the export takes whatever the project holds.
    assert export[export.index("-process") + 1] == "-noanalysis" and "-readOnly" in export
    assert {"host", "repository", "path", "revision"} <= set(server.script.copies[0])


def test_program_search_indexes_what_a_saved_program_export_writes(server):
    from commands import search_index

    index = server.tmp / "index.sqlite"
    for revision in (3, 4):
        folder = server.tmp / f"r{revision}"
        ve.run(saved(server, folder.name, revision=revision))
        reply = search_index.add(index, folder)
    assert reply["collection"] == "weather-lab/Weather" + SELECTION["path"] and reply["state"] == "updated"
    (program,) = search_index.collections(index)
    assert program["revision"] == 4 and program["records"] == {
        kind: count["total"] for kind, count in records(folder)[0]["counts"].items() if kind in search_index.KINDS}
    assert set(program["missing"]["not_indexed"]) == set(records(folder)[0]["kinds"]) - set(search_index.KINDS)
    with pytest.raises(search_index.Problem, match="EXPORT_OLDER"):
        search_index.add(index, server.tmp / "r3")


def test_only_the_copy_gets_the_login_and_no_output_names_the_server_or_the_account(server):
    ve.run(saved(server))
    copy_env, export_env = server.environments
    assert copy_env["SPT_COPY_PASSWORD"] == PASSWORD and copy_env["SPT_COPY_USER"] == "viewer"
    options = shlex.split(copy_env["JAVA_TOOL_OPTIONS"])
    # A server that was not started with -u takes the name of Java's user.
    assert {"-Duser.name=viewer", f"-Dghidra.cacerts={server.tmp / 'ca.crt'}"} <= set(options)
    assert not {"SPT_COPY_PASSWORD", "SPT_COPY_USER"} & set(export_env)
    # Of two values for one property, Java takes the last.
    assert [part for part in options if "user.name" in part] == ["-Duser.name=reader", "-Duser.name=viewer"]
    assert "viewer" not in export_env["JAVA_TOOL_OPTIONS"] and "cacerts" not in export_env["JAVA_TOOL_OPTIONS"]
    assert not any(PASSWORD in part or "viewer" in part for command in server.commands for part in command)
    assert PASSWORD not in str(server.script.copies)
    for path, data in snapshot(server.tmp / "export").items():
        assert not any(text in data for text in (PASSWORD.encode(), b"viewer", b"example.invalid")), path


def test_without_a_certificate_the_image_s_own_authorities_decide(server):
    server.settings = replace(server.settings, ca=None)
    ve.run(saved(server))
    assert "cacerts" not in server.environments[0]["JAVA_TOOL_OPTIONS"]


@pytest.mark.parametrize("code", sorted(ve.REFUSED))
def test_a_refused_copy_says_why_and_can_resume(server, code):
    server.script.copy_outcome = "refused " + code
    with pytest.raises(ve.ExportError) as exc:
        ve.run(saved(server))
    assert exc.value.code == code and exc.value.message == ve.REFUSED[code]
    assert beat(server.tmp / "export")["phase"] == "failed" and len(server.commands) == 1
    # The project of the failed copy names the account.
    assert not (server.tmp / "export/project").exists()
    assert not any(b"viewer" in data for data in snapshot(server.tmp / "export").values())
    server.script.copy_outcome = "copied"
    assert ve.run(saved(server, resume=True))["state"] == "complete"


def test_the_raw_output_of_a_copy_is_kept_only_on_request(server):
    path = server.tmp / "copy.log"
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(server, backend_log=path))
    assert exc.value.code == "INVALID_ARGUMENTS"
    ve.run(saved(server, backend_log=path))
    assert path.stat().st_mode & 0o777 == 0o600 and "copy.log" not in str(snapshot(server.tmp / "export").keys())
    with pytest.raises(ve.ExportError) as exc:
        ve.run(saved(server, "second", backend_log=path))
    assert exc.value.code == "TARGET_EXISTS" and not (server.tmp / "second").exists()
    with pytest.raises(ve.ExportError) as exc:
        ve.run(saved(server, "second", backend_log=server.tmp / "missing/copy.log"))
    assert exc.value.code == "OUTPUT_UNWRITABLE" and not (server.tmp / "second").exists()


def test_a_resume_after_the_copy_accepts_the_same_command(server):
    path = server.tmp / "copy.log"
    server.script.stop_at = ("function", 3)
    with pytest.raises(ve.ExportError):
        ve.run(saved(server, backend_log=path))
    kept = path.read_bytes()
    # A refused resume makes no log, so the corrected command can use the name.
    with pytest.raises(ve.ExportError) as exc:
        ve.run(saved(server, resume=True, revision=9, backend_log=server.tmp / "other.log"))
    assert exc.value.code == "CHECKPOINT_MISMATCH" and not (server.tmp / "other.log").exists()
    assert ve.run(saved(server, resume=True, backend_log=path))["state"] == "complete"
    assert path.read_bytes() == kept


@pytest.mark.parametrize("outcome,detail", [
    ("failed java.io.IOException", " (java.io.IOException)"), ("refused SOMETHING_NEW", " (SOMETHING_NEW)"),
    ("failed <script>", ""), ("", ""),
])
def test_a_failed_copy_never_starts_the_export(server, outcome, detail):
    server.script.copy_outcome = outcome
    with pytest.raises(ve.ExportError) as exc:
        ve.run(saved(server))
    assert exc.value.code == "EXPORT_FAILED" and f"from the server{detail};" in exc.value.message
    assert len(server.commands) == 1


def test_a_resume_reads_the_copy_and_not_the_server(server):
    ve.run(saved(server, "clean"))
    server.script.copies.clear()
    server.script.crash_after = 5
    with pytest.raises(ve.ExportError):
        ve.run(saved(server))
    assert ve.run(saved(server, resume=True))["runs"] == 2
    assert len(server.script.copies) == 1
    assert records(server.tmp / "export")[1] == records(server.tmp / "clean")[1]


@pytest.fixture
def local(env, monkeypatch):
    monkeypatch.setattr(local_project, "CONFIGURATION", env.tmp / "no-settings")
    env.project = env.tmp / "ghidra"
    (env.project / "work.rep/idata").mkdir(parents=True)
    (env.project / "work.gpr").write_bytes(b"")
    (env.project / "work.rep/project.prp").write_text(
        '<FILE_INFO><BASIC_INFO><STATE NAME="OWNER" TYPE="string" VALUE="someone" /></BASIC_INFO></FILE_INFO>')
    (env.project / "work.rep/idata/program").write_bytes(DATA)
    return env


def marked(env, name="export", **overrides):
    return args(env, name, **{"file": None, "local_project": env.project, **overrides})


def test_a_program_of_a_local_project_is_exported_as_it_was_saved(local, capfd):
    before = snapshot(local.project)
    result = ve.run(marked(local))
    assert result["state"] == "complete" and local.script.analyses == 0 and not local.script.repairs
    assert snapshot(local.project) == before and not list((local.tmp / "scratch").iterdir())
    manifest, _ = records(local.tmp / "export")
    # The path is the one of the only program in the project.
    project = {"name": "work", "program_path": "/firmware/sample", "sha256": local_project_digest(local.project)}
    assert manifest["project"] == project and manifest["identity"]["program"] == {"project": project} and manifest["source"] is None
    assert manifest["identity"]["analysis"] == manifest["options"]["analysis"] == "saved"
    assert manifest["program"]["file_name"] == "sample" and manifest["program"]["size"] is None
    assert manifest["program"]["sha256"] == hashlib.sha256(DATA).hexdigest()
    export = local.commands[-1]
    assert export[export.index("-process") + 1] == "-noanalysis" and "-readOnly" in export
    beats = [json.loads(line) for line in capfd.readouterr().err.splitlines() if line.startswith("{")]
    assert beats[0]["data"]["phase"] == "copy" and beats[0]["data"]["progress"]["text"] == "reading the project"


@pytest.fixture
def packed(env):
    env.packed = env.tmp / "Sample 2.GZF"
    env.packed.write_bytes(DATA)
    return env


def test_a_program_that_ghidra_packed_is_exported_as_it_was_saved(packed, capfd):
    assert ve.run(args(packed, file=packed.packed))["state"] == "complete"
    assert packed.script.analyses == 0 and not packed.script.repairs and packed.packed.read_bytes() == DATA
    (config,) = packed.script.copies
    assert config["name"] == "Sample 2" and not {"host", "project"} & set(config)
    manifest, _ = records(packed.tmp / "export")
    project = {"name": "Sample 2.GZF", "program_path": "/Sample 2", "sha256": hashlib.sha256(DATA).hexdigest()}
    assert manifest["project"] == project and manifest["identity"]["program"] == {"project": project} and manifest["source"] is None
    assert manifest["identity"]["analysis"] == manifest["options"]["analysis"] == "saved"
    # The digest of the packed file is not the one of the binary, so it does not stand there.
    assert manifest["program"]["file_name"] == "Sample 2" and manifest["program"]["size"] is None
    beats = [json.loads(line) for line in capfd.readouterr().err.splitlines() if line.startswith("{")]
    assert beats[0]["data"]["phase"] == "copy" and "unpacks" in beats[0]["data"]["progress"]["text"]


def test_a_program_without_a_noted_digest_is_exported_too(packed, local):
    """Ghidra then says "unknown"."""
    packed.script.noted = "unknown"
    assert ve.run(args(packed, file=packed.packed))["state"] == "complete"
    assert ve.run(marked(local, "project"))["state"] == "complete"
    for name in ("export", "project"):
        manifest, _ = records(packed.tmp / name)
        assert manifest["program"]["sha256"] is None


def test_a_packed_file_without_a_program_leaves_nothing(packed):
    packed.script.copy_outcome = "refused NOT_A_PROGRAM"
    with pytest.raises(ve.ExportError, match="did not pack a program") as exc:
        ve.run(args(packed, file=packed.packed))
    assert exc.value.code == "NOT_A_PROGRAM" and not (packed.tmp / "export").exists()
    with pytest.raises(ve.ExportError, match="leave out --no-analysis"):
        ve.run(args(packed, file=packed.packed, no_analysis=True))


def test_an_export_of_a_packed_program_goes_on_only_with_the_same_file(packed):
    packed.script.copy_outcome = "failed java.io.IOException"
    with pytest.raises(ve.ExportError, match="did not unpack"):
        ve.run(args(packed, file=packed.packed))
    packed.script.copy_outcome = "copied"
    packed.script.program_missing = True
    with pytest.raises(ve.ExportError):
        ve.run(args(packed, file=packed.packed, resume=True))
    packed.script.program_missing = False
    packed.packed.write_bytes(DATA + b"x")
    with pytest.raises(ve.ExportError, match="another program"):
        ve.run(args(packed, file=packed.packed, resume=True))
    packed.packed.write_bytes(DATA)
    assert ve.run(args(packed, file=packed.packed, resume=True))["state"] == "complete" and len(packed.script.copies) == 2


def local_project_digest(folder):
    lines = [f"{hashlib.sha256((folder / name).read_bytes()).hexdigest()}  {name}\n"
             for name in ("work.gpr", "work.rep/idata/program", "work.rep/project.prp")]
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def test_program_search_takes_a_marked_up_program_for_the_same_one_as_its_binary(local):
    from commands import search_index

    index = local.tmp / "index.sqlite"
    ve.run(args(local, "plain"))
    ve.run(marked(local, "marked"))
    names = [search_index.add(index, local.tmp / name)["collection"] for name in ("plain", "marked")]
    assert names[0] == names[1] and names[0].startswith("sample@")
    (program,) = search_index.collections(index)
    assert program["exported"] == records(local.tmp / "marked")[0]["created"]


@pytest.mark.parametrize("path,code,said", [
    (None, "INVALID_ARGUMENTS", "it has /a, /b"), ("/c", "PATH_NOT_FOUND", "it has /a, /b"), ("a", "INVALID_ARGUMENTS", "starts with /")])
def test_a_wrong_path_names_the_programs_and_leaves_nothing(local, path, code, said):
    local.script.programs = ["/a", "/b"]
    with pytest.raises(ve.ExportError) as exc:
        ve.run(marked(local, path=path))
    assert exc.value.code == code and said in exc.value.message and not (local.tmp / "export").exists()
    assert ve.run(marked(local, path="/b"))["state"] == "complete"


def test_the_message_about_a_project_with_many_or_no_programs_stays_short(local):
    local.script.programs = [f"/{n:02}" for n in range(25)]
    with pytest.raises(ve.ExportError, match="/19 and 5 more$"):
        ve.run(marked(local))
    local.script.programs = ["/" + "a" * 90 + "/one", "/" + "a" * 90 + "/two"]
    with pytest.raises(ve.ExportError, match="/a{90}/one, /a{90}/two$"):
        ve.run(marked(local))
    local.script.programs = []
    with pytest.raises(ve.ExportError, match="it has none$"):
        ve.run(marked(local))


@pytest.mark.parametrize("change", [
    {"file": Path("sample")}, {"repository": "Weather"}, {"revision": 1}, {"no_analysis": True}, {"backend_log": Path("log")}])
def test_a_local_project_goes_with_no_other_program(local, change):
    with pytest.raises(ve.ExportError) as exc:
        ve.run(marked(local, **change))
    assert exc.value.code == "INVALID_ARGUMENTS" and not (local.tmp / "export").exists()


def test_a_project_that_cannot_be_copied_leaves_nothing_and_says_why(local, monkeypatch):
    def refused():
        with pytest.raises(ve.ExportError) as exc:
            ve.run(marked(local))
        assert not (local.tmp / "export").exists() and not local.commands and not list((local.tmp / "scratch").iterdir())
        return exc.value

    (local.project / "work.lock").write_bytes(b"")
    assert refused().code == "PROJECT_OPEN"
    (local.project / "work.lock").unlink()
    with monkeypatch.context() as patch:
        patch.setattr(local_project, "MIN_FREE", 1 << 60)
        found = refused()
        assert found.code == "NO_ROOM_FOR_COPY" and "--scratch-dir" in found.message and str(local.tmp / "scratch") in found.message
    with monkeypatch.context() as patch:
        patch.setattr(local_project, "_copy", lambda *_: os.kill(os.getpid(), signal.SIGTERM))
        assert refused().code == "STOPPED"
    properties = local.project / "work.rep/project.prp"
    properties.write_text(properties.read_text().replace("OWNER", "SERVER"))
    found = refused()
    assert found.code == "PROJECT_ON_SERVER" and "--repository" in found.message


def test_a_resume_goes_on_with_the_copy_while_the_project_changes(local):
    ve.run(marked(local, "clean"))
    local.script.copies.clear()
    local.script.crash_after = 5
    with pytest.raises(ve.ExportError):
        ve.run(marked(local))
    digest = local_project_digest(local.project)
    # Somebody goes on with the work in Ghidra.
    (local.project / "work.lock").write_bytes(b"")
    (local.project / "work.rep/idata/program").write_bytes(b"changed")
    before = snapshot(local.tmp / "export")
    for change in ({"path": "/other"}, {"local_project": None, "file": local.binary}):
        with pytest.raises(ve.ExportError) as exc:
            ve.run(marked(local, resume=True, **change))
        assert exc.value.code == "CHECKPOINT_MISMATCH" and snapshot(local.tmp / "export") == before
    assert ve.run(marked(local, resume=True))["runs"] == 2 and len(local.script.copies) == 1
    manifest, found = records(local.tmp / "export")
    assert manifest["project"]["sha256"] == digest and found == records(local.tmp / "clean")[1]


def test_a_resume_after_a_failed_copy_takes_the_project_as_it_is_now(local):
    local.script.copy_outcome = "failed java.io.IOException"
    with pytest.raises(ve.ExportError) as exc:
        ve.run(marked(local))
    assert exc.value.code == "EXPORT_FAILED" and "resume" in exc.value.message
    local.script.copy_outcome = "copied"
    (local.project / "work.rep/user").mkdir()
    (local.project / "work.rep/project.prp").write_text("<FILE_INFO />")
    assert ve.run(marked(local, resume=True, path="/firmware/sample"))["state"] == "complete"
    assert records(local.tmp / "export")[0]["project"]["sha256"] == local_project_digest(local.project)


def test_a_wrong_path_does_not_stick_to_an_export_that_has_nothing_yet(local):
    local.script.programs = ["/a", "/b"]
    local.script.copy_outcome = "failed java.io.IOException"
    with pytest.raises(ve.ExportError):
        ve.run(marked(local, path="/a"))
    for path, code in (("/typo", "PATH_NOT_FOUND"), (None, "INVALID_ARGUMENTS")):
        with pytest.raises(ve.ExportError) as exc:
            ve.run(marked(local, resume=True, path=path))
        assert exc.value.code == code and (local.tmp / "export").is_dir()
    local.script.copy_outcome = "copied"
    ve.run(marked(local, resume=True, path="/b"))
    assert records(local.tmp / "export")[0]["project"]["program_path"] == "/b"


def test_a_copy_that_ghidra_refuses_is_no_wrong_path(local):
    local.script.copy_outcome = "refused CONNECTION_FAILED"
    with pytest.raises(ve.ExportError) as exc:
        ve.run(marked(local, path="/firmware/sample"))
    assert exc.value.code == "EXPORT_FAILED" and (local.tmp / "export/logs/analyzeHeadless.log").exists()


@pytest.mark.parametrize("resume", [False, True])
def test_the_copy_of_a_killed_run_goes_before_the_place_of_a_new_one_is_chosen(local, monkeypatch, resume):
    if resume:
        local.script.copy_outcome = "failed java.io.IOException"
        with pytest.raises(ve.ExportError):
            ve.run(marked(local))
        local.script.copy_outcome = "copied"
    left, held = (local.tmp / f"{ve._beside(local.tmp / 'export')}{name}" for name in ("abcdefgh", "hgfedcba"))
    for folder in (left, held):
        (folder / "local").mkdir(parents=True)
    looks = []
    monkeypatch.setattr(ve, "free_space", lambda folder: looks.append(left.exists()) or 1 << 40)
    # Another run of the same export, which is still at work.
    fd = os.open(held, os.O_RDONLY)
    ve.fcntl.flock(fd, ve.fcntl.LOCK_EX)
    try:
        assert ve.run(marked(local, resume=resume, scratch_dir=None))["state"] == "complete"
    finally:
        os.close(fd)
    assert looks and not any(looks) and held.exists() and not left.exists()


def test_only_what_is_beside_the_export_goes_after_a_kill(local):
    """Other exports can use a named scratch folder at the same time."""
    beside, theirs = (folder / f"{ve._beside(Path('export'))}abcdefgh" for folder in (local.tmp, local.tmp / "scratch"))
    for folder in (beside, theirs):
        folder.mkdir()
    ve.run(marked(local))
    assert not beside.exists() and list((local.tmp / "scratch").iterdir()) == [theirs]


def test_a_long_copy_of_a_project_shows_how_far_it_is(local, monkeypatch, capfd):
    monkeypatch.setattr(local_project, "size", lambda _: 0)
    monkeypatch.setattr(ve, "beat_seconds", lambda _: 0)
    monkeypatch.setattr(local_project, "BLOCK", 1 << 20)
    (local.project / "work.rep/idata/other").write_bytes(bytes(3 << 20))
    local.script.copy_outcome = "failed java.io.IOException"
    for resume in (False, True):
        capfd.readouterr()
        with pytest.raises(ve.ExportError) as exc:
            ve.run(marked(local, resume=resume))
        assert exc.value.code == "EXPORT_FAILED"
        steps = [json.loads(row)["data"]["progress"] for row in capfd.readouterr().err.splitlines()]
        texts = [step["text"] for step in steps if step and step["name"] == "take"]
        assert {"reading the project", "reading the project: 1 of 3 MiB (33%)", "reading the project: 3 of 3 MiB (100%)"} <= set(texts)
    # A run that goes on tells it in the file too. An empty folder stays empty until the export begins.
    seen, real = [], local_project.prepare

    def prepare(*a):
        found = real(*a)
        seen.append(beat(local.tmp / "export")["phase"])
        return found

    monkeypatch.setattr(local_project, "prepare", prepare)
    with pytest.raises(ve.ExportError):
        ve.run(marked(local, resume=True))
    assert seen == ["copy"]
    monkeypatch.setattr(local_project, "prepare", real)
    (local.tmp / "empty").mkdir()
    local.script.copy_outcome = "copied"
    assert ve.run(marked(local, "empty", resume=True))["state"] == "complete"


def test_no_status_of_a_run_that_ended_says_that_it_copies(local, monkeypatch):
    local.script.copy_outcome = "failed java.io.IOException"
    with pytest.raises(ve.ExportError):
        ve.run(marked(local))
    before = snapshot(local.tmp / "export")
    (local.project / "work.lock").write_bytes(b"")
    with pytest.raises(ve.ExportError, match="lock file"):
        ve.run(marked(local, resume=True))
    assert snapshot(local.tmp / "export") == before
    (local.project / "work.lock").unlink()
    real = local_project._copy
    for error, phase in ((PermissionError, "failed"), (KeyboardInterrupt, "stopped")):
        def copy(source, target, properties, tell):
            real(source, target, properties, tell)
            if source.name == "program":
                assert beat(local.tmp / "export")["phase"] == "copy"
                raise error

        monkeypatch.setattr(local_project, "_copy", copy)
        with pytest.raises(ve.ExportError):
            ve.run(marked(local, resume=True))
        assert beat(local.tmp / "export")["phase"] == phase
    monkeypatch.setattr(local_project, "_copy", real)
    (local.tmp / "export/records").mkdir()
    (local.tmp / "export/records/mine").write_bytes(b"")
    with pytest.raises(ve.ExportError, match="unexpected file"):
        ve.run(marked(local, resume=True))
    assert beat(local.tmp / "export")["phase"] == "failed"


def test_a_run_of_an_older_reader_keeps_its_scratch_folder(local):
    output = local.tmp / "export"
    output.mkdir()
    theirs = local.tmp / f"{ve._beside(output)}abcdefgh"
    theirs.mkdir()
    # It holds the lock of the export, but none on its scratch folder.
    with ve._locked(output), pytest.raises(ve.ExportError) as exc:
        ve.run(marked(local, resume=True))
    assert exc.value.code == "EXPORT_BUSY" and theirs.exists()


def test_a_scratch_folder_that_ghidra_refuses_is_named_before_the_copy(local):
    (local.tmp / ".cache").mkdir()
    with pytest.raises(ve.ExportError) as exc:
        ve.run(marked(local, scratch_dir=local.tmp / ".cache"))
    assert exc.value.code == "INVALID_ARGUMENTS" and "--scratch-dir" in exc.value.message
    assert not (local.tmp / "export").exists() and not local.commands


def test_the_gaps_of_a_local_project_are_filled_without_it(local):
    local.script.slow = {2}
    assert ve.run(marked(local))["timeouts"] == 1
    shutil.rmtree(local.project)
    local.script.slow = set()
    result = refill(local)
    manifest, _ = records(local.tmp / "export")
    assert result["timeouts"] == 0 and manifest["project"]["program_path"] == "/firmware/sample"
    assert local.commands[-1][local.commands[-1].index("-process") + 1] == "-noanalysis"


@pytest.mark.parametrize("change", [{"revision": 4}, {"path": "/products/v2/other"}, {"repository": "Other"}])
def test_a_resume_of_another_saved_program_is_refused(server, change):
    server.script.crash_after = 5
    with pytest.raises(ve.ExportError):
        ve.run(saved(server))
    before = snapshot(server.tmp / "export")
    with pytest.raises(ve.ExportError) as exc:
        ve.run(saved(server, resume=True, **change))
    assert exc.value.code == "CHECKPOINT_MISMATCH" and snapshot(server.tmp / "export") == before


@pytest.mark.parametrize("change", [
    {"path": None}, {"repository": None}, {"revision": 0}, {"path": "products"},
    {"path": "/"}, {"path": "/a//b"}, {"path": "/a/../b"}, {"repository": "a/b"}, {"no_analysis": True},
    {"file": Path("sample")}, {"repository": None, "path": None, "revision": None},
])
def test_an_incomplete_or_mixed_selection_is_refused(server, change):
    with pytest.raises(ve.ExportError) as exc:
        ve.run(saved(server, **change))
    assert exc.value.code == "INVALID_ARGUMENTS" and not (server.tmp / "export").exists()


def test_without_a_revision_the_newest_one_is_exported_to_its_end(server, monkeypatch):
    newest = [3, 4]
    monkeypatch.setattr(ve, "newest_revision", lambda *_: newest.pop(0))
    server.script.crash_after = 5
    with pytest.raises(ve.ExportError):
        ve.run(saved(server, revision=None))
    server.script.crash_after = None
    # Revision 4 was saved meanwhile. The export that was begun stays one of revision 3.
    assert ve.run(saved(server, resume=True, revision=None))["state"] == "complete"
    assert records(server.tmp / "export")[0]["source"]["revision"] == 3 and newest == [4]
    assert ve.run(saved(server, "other", revision=None))["state"] == "complete"
    assert records(server.tmp / "other")[0]["source"]["revision"] == 4


def test_a_server_that_does_not_say_the_newest_revision(server, monkeypatch, tmp_path):
    from commands.ghidra_reader import transport

    for said, code in (("PATH_NOT_FOUND", "PATH_NOT_FOUND"), ("BRIDGE_INCOMPATIBLE", "CONNECTION_FAILED")):
        def refuse(*_, said=said):
            raise server_config.ReaderError(said)

        monkeypatch.setattr(transport, "connected", refuse)
        with pytest.raises(ve.ExportError) as exc:
            ve.run(saved(server, revision=None))
        assert exc.value.code == code and not (server.tmp / "export").exists()


def test_bad_server_settings_leave_no_output(env, monkeypatch):
    def load():
        raise server_config.ReaderError("CONFIG_INVALID")

    monkeypatch.setattr(server_config, "load", load)
    with pytest.raises(ve.ExportError) as exc:
        ve.run(saved(env))
    assert exc.value.code == "CONFIG_INVALID" and not (env.tmp / "export").exists()


def test_a_local_export_never_reads_the_server_settings(env, monkeypatch):
    monkeypatch.setattr(server_config, "load", lambda: pytest.fail("read the settings"))
    ve.run(args(env, heap_mb=3000))
    assert records(env.tmp / "export")[0]["source"] is None and env.script.copies == []
    assert {e["GHIDRA_HEADLESS_MAXMEM"] for e in env.environments} == {"3000M"}


def test_server_settings_are_refused(env, monkeypatch):
    monkeypatch.setenv("GHIDRA_SERVER_HOST", "shared.invalid")
    with pytest.raises(Exception) as exc:
        ve.run(args(env))
    assert getattr(exc.value, "code", None) == "SERVER_WRITE_FORBIDDEN"
    assert not (env.tmp / "export").exists()


# ---- Record schema --------------------------------------------------------------------------------


def validator():
    return Draft7Validator(json.loads(ve.RECORD_SCHEMA.read_bytes()))


@pytest.mark.parametrize("item", [FUNCTION, DATA_TYPE, STRING])
def test_complete_records_match_the_schema(item):
    validator().validate(item)
    missing = {k: v for k, v in item.items() if k not in ("decompiled", "path", "references")}
    assert not validator().is_valid(missing)


def test_records_may_gain_fields_but_not_lose_required_ones():
    added = {**FUNCTION, "new_optional_field": {"anything": [1, 2]}}
    validator().validate(added)
    timed_out = {"format": ve.FORMAT, "kind": "function", "id": "function:1", "name": "slow",
                 "status": "timed_out", "stage": "decompile", "limit_seconds": 120.0}
    validator().validate(timed_out)
    assert not validator().is_valid({k: v for k, v in timed_out.items() if k != "stage"})
    failed = {**timed_out, "status": "error", "error": {"type": "java.lang.IllegalStateException", "message": None}}
    del failed["limit_seconds"]
    validator().validate(failed)
    assert not validator().is_valid({**failed, "format": "spt.ghidra-verbose/2-draft"})


def test_the_uses_of_the_globals_are_written_beside_the_records(env):
    result = ve.execute(args(env))
    manifest, _ = records(env.tmp / "export")
    [listed, behind] = manifest["derived"]
    assert behind["path"] == "derived/pointer_access-00001.jsonl" and behind["records"] == 0
    data = (env.tmp / "export" / listed["path"]).read_bytes()
    assert listed["sha256"] == hashlib.sha256(data).hexdigest() and listed["bytes"] == len(data)
    rows = [json.loads(line) for line in data.splitlines()]
    assert len(rows) == listed["records"] == env.script.items["function"]
    assert {(row["address"], row["path"], row["access_kind"], row["method"]) for row in rows} == {
        ("00404000", "", "read", "direct")}
    assert manifest["derived_errors"] == [] and result["derived_errors"] == 0


def test_no_uses_without_functions_or_globals(env):
    ve.execute(args(env, kinds="functions"))
    manifest, _ = records(env.tmp / "export")
    assert manifest["derived"] == [] and not (env.tmp / "export" / "derived").exists()


def test_the_export_is_complete_when_the_uses_cannot_be_joined(env, monkeypatch):
    def fail(_self, _tick):
        raise KeyError("base")

    monkeypatch.setattr(ve.global_access.Join, "rows", fail)
    result = ve.execute(args(env))
    manifest, _ = records(env.tmp / "export")
    assert result["state"] == "complete" and result["derived_errors"] == 2
    # The second file follows from the first.
    assert manifest["derived"] == [] and manifest["derived_errors"] == [
        {"kind": "global_access", "type": "KeyError"}, {"kind": "pointer_access", "type": "ValueError"}]


@pytest.mark.parametrize("module,name", [(ve.global_access.Join, "rows"), (ve.pointer_access, "rows"), (ve, "_write_rows"),
                                         (ve.profile, "load")])
@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_a_stop_in_the_last_part_never_completes_the_export(env, monkeypatch, module, name, signum):
    ve.run(args(env, name="reference"))

    def stopped(*_args, **_options):
        os.kill(os.getpid(), signum)
        pytest.fail("the signal did not stop the step")

    # Ghidra's launches read the profile too, so only this part gets the signal.
    real = ve.finalize

    def finalize(*a, **k):
        with monkeypatch.context() as patch:
            patch.setattr(module, name, stopped)
            return real(*a, **k)

    with monkeypatch.context() as patch:
        patch.setattr(ve, "finalize", finalize)
        with pytest.raises(ve.ExportError) as exc:
            ve.run(args(env))
    root = env.tmp / "export"
    assert exc.value.code == "STOPPED" and beat(root)["phase"] == "stopped"
    # The process ends now, and a second Ctrl+C must not end its report.
    assert signal.getsignal(signum) == signal.SIG_IGN
    assert not (root / "manifest.json").exists() and (root / ve.PROJECT).is_dir()
    assert ve.run(args(env, resume=True))["derived_errors"] == 0
    whole = {path: (env.tmp / "reference" / path).read_bytes()
             for path in ("derived/global_access-00001.jsonl", "derived/pointer_access-00001.jsonl")}
    assert {path: (root / path).read_bytes() for path in whole} == whole
    assert records(root)[1] == records(env.tmp / "reference")[1]


def test_a_stop_after_the_manifest_leaves_a_complete_export(env, monkeypatch):
    real = ve.shutil.rmtree

    def removed(path, *a, **k):
        # Only here. The run removes its scratch folder with the same function, when it no longer handles signals.
        if Path(path).name == ve.PROJECT:
            assert (env.tmp / "export/manifest.json").exists()
            os.kill(os.getpid(), signal.SIGTERM)
        return real(path, *a, **k)

    monkeypatch.setattr(ve.shutil, "rmtree", removed)
    assert ve.run(args(env))["state"] == "complete" and not (env.tmp / "export" / ve.PROJECT).exists()


def test_a_failed_search_for_functions_is_told(env):
    env.script.finder_ends = False
    result = ve.execute(args(env))
    manifest, _ = records(env.tmp / "export")
    assert result["derived_errors"] == 1
    assert manifest["derived_errors"] == [{"kind": "found_by_reader", "type": "ScriptFailed"}]


def test_no_search_for_functions_without_analysis(env):
    env.script.finder_ends = False
    ve.execute(args(env, no_analysis=True))
    assert records(env.tmp / "export")[0]["derived_errors"] == []


def test_what_the_analysis_left_out_is_added_once(env):
    env.script.stop_at = ("function", 3)
    with pytest.raises(ve.ExportError):
        ve.run(args(env, analysis_seconds=0))
    result = ve.run(args(env, resume=True, analysis_seconds=0))
    manifest = records(env.tmp / "export")[0]
    assert len(env.script.repairs) == 1 and env.script.repairs[0] == {"budget": "0", "each": "120", "limit_ms": "0", "before": "analyzed false\n"}
    repair = manifest["analysis"]["repair"]
    assert {key: repair[key] for key in repair if key != "seconds"} == {
        "state": "done", "open_jumps": 5, "repaired": 2, "not_looked_at": 0, "changes": "analyzed", "tries": 1}
    assert "switch" not in ve.summary(result)


@pytest.mark.parametrize("change, options, state, says", [
    ({"repair_fails": True}, {}, "failed", "that step failed"),
    ({"switches": "5 2 3 0"}, {"analysis_seconds": 600}, "done", "3 got no answer, or none in time"),
    ({"changes_cut": True}, {}, "done", "was not analyzed to the end"),
    ({"cut": "memory"}, {}, "done", "was not analyzed to the end"),
    # What Ghidra logs when the disk gets full while it saves. It still exits 0.
    ({"repair_log": b"ERROR /sample Error during analysis: No space left on device (HeadlessAnalyzer)\n"}, {}, "failed", "that step failed"),
])
def test_a_repair_that_does_not_end_is_told_and_costs_nothing(env, change, options, state, says):
    vars(env.script).update(change)
    result = ve.run(args(env, **options))
    manifest = records(env.tmp / "export")[0]
    assert manifest["analysis"]["repair"]["state"] == state and says in " ".join(ve.summary(result).split())
    assert manifest["counts"]["function"]["complete"] == 7
    limit = options.get("analysis_seconds", 3600)
    assert env.script.repairs == [{"budget": str(limit // 2), "each": "120", "limit_ms": str(limit * 500),
                                   "before": f"analyzed {'memory' if change.get('cut') else 'false'}\n"}]


def test_without_room_for_the_copy_the_export_goes_on(env):
    env.script.no_room = True
    ve.run(args(env))
    repair = records(env.tmp / "export")[0]["analysis"]["repair"]
    assert repair["state"] == "failed" and repair["tries"] == 1 and not env.script.repairs
    # Not half a copy, which can be large.
    assert not list((env.tmp / "export").glob("project-*"))


def test_a_repair_that_ends_the_container_is_not_begun_without_end(env, monkeypatch):
    class Killed(BaseException):
        """Nothing of the program runs after it."""

    def killed(*_args, **_options):
        raise Killed

    with monkeypatch.context() as patch:
        patch.setattr(ve, "_repair", killed)
        for resume in (False, True):
            with pytest.raises(Killed):
                ve.run(args(env, resume=resume))
        assert ve.run(args(env, resume=True))["state"] == "complete"
    repair = records(env.tmp / "export")[0]["analysis"]["repair"]
    assert repair == {"state": "failed", "seconds": 0, "tries": 2} and env.script.analyses == 1


def test_a_repair_that_a_person_stops_is_begun_again(env, monkeypatch):
    def stopped(*_args, **_options):
        raise ve.ExportError("STOPPED", "stopped by a signal")

    with monkeypatch.context() as patch:
        patch.setattr(ve, "_repair", stopped)
        for resume in (False, True, True):
            with pytest.raises(ve.ExportError):
                ve.run(args(env, resume=resume))
    ve.run(args(env, resume=True))
    repair = records(env.tmp / "export")[0]["analysis"]["repair"]
    assert (repair["state"], repair["tries"], env.script.analyses) == ("done", 1, 1)


def test_an_analysis_of_the_changes_that_failed_is_told(env):
    env.script.repair_log += b"ERROR REPORT SCRIPT ERROR: SptVerboseExport.java : x (HeadlessAnalyzer)\n"
    result = ve.run(args(env))
    assert records(env.tmp / "export")[0]["analysis"]["repair"]["changes"] == "failed"
    assert "was not analyzed to the end" in " ".join(ve.summary(result).split())


@pytest.mark.parametrize("stop", ["copy", "old", "new"])
def test_a_stop_at_any_moment_of_the_repair_keeps_a_whole_program(env, monkeypatch, stop):
    """While Ghidra writes the copy, between the two steps that put it in place, and before the old one is gone."""
    output = env.tmp / "export"
    swap = ve._swap_project

    def stopped(folder):
        if stop == "copy":
            (folder / "project-new/spt-verbose.rep").rename(folder / "project-new/broken")
        elif stop == "old":
            (folder / "project").rename(folder / "project-old")
        else:
            swap(folder)
            shutil.copytree(folder / "project", folder / "project-old")
        raise Killed

    with monkeypatch.context() as patch:
        patch.setattr(ve, "_swap_project", stopped)
        patch.setattr(ve, "_recover_project", lambda folder: None)   # A kill leaves no time for it.
        with pytest.raises(Killed):
            ve.run(args(env))
    assert (output / "project-new").exists() or (output / "project-old").exists()
    assert ve.run(args(env, resume=True))["state"] == "complete" and env.script.analyses == 1
    assert len(env.script.repairs) == 2 and not list(output.glob("project*"))


def test_a_failed_repair_gets_another_try_before_the_first_record(env):
    env.script.repair_fails = env.script.program_missing = True
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    env.script.repair_fails = False
    ve.run(args(env, resume=True))
    assert len(env.script.repairs) == 2 and records(env.tmp / "export")[0]["analysis"]["repair"]["state"] == "done"


def test_an_export_of_an_older_reader_goes_on_with_its_own_program(env):
    env.script.stop_at = ("function", 3)
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    path = env.tmp / "export" / "checkpoint.json"
    data = json.loads(path.read_text())
    del data["analysis"]["repair"]
    path.write_text(json.dumps(data))
    env.script.repairs.clear()
    ve.run(args(env, resume=True))
    assert env.script.repairs == [] and "repair" not in records(env.tmp / "export")[0]["analysis"]


def test_packaging_and_compatibility_declaration():
    for name in ("commands/ghidra_reader/SptVerboseExport.java", "commands/ghidra_reader/SptCopyProgram.java",
                 "commands/ghidra_reader/SptFindFunctions.java", "commands/ghidra_reader/SptRepairSwitches.java", "commands/ghidra_reader/SptSwitchProof.java",
                 "commands/ghidra_reader/SptSwitchDecompiler.java", "commands/ghidra_reader/pointer_access.py",
                 "schemas/ghidra-pointer-access.schema.json",
                 "commands/ghidra_reader/verbose_export.py", "commands/ghidra_reader/global_access.py",
                 "schemas/ghidra-global-access.schema.json",
                 "schemas/ghidra-verbose-record.schema.json", "schemas/ghidra-verbose-manifest.schema.json"):
        assert name in build.SOURCES
    declared = json.loads(Path(cli.__file__).with_name("compatibility.json").read_bytes())["verbose_export"]
    assert declared == {
        "stability": "experimental", "default": False, "command": "export-verbose",
        "format": ve.FORMAT, "checkpoint": ve.CHECKPOINT_FORMAT, "heartbeat": job_answers.PROGRESS,
        "record_schema": "schemas/ghidra-verbose-record.schema.json",
        "manifest_schema": "schemas/ghidra-verbose-manifest.schema.json",
        "kinds": ["functions", "data-types", "strings", "globals", "memory"],
        "server_access": True, "same_build_only": True,
        "total_seconds": {"min": 60, "default": ve.DEFAULT_TOTAL_SECONDS, "max": ve.MAX_TOTAL_SECONDS},
        "analysis_seconds": {"min": 10, "default": ve.DEFAULT_ANALYSIS_SECONDS, "max": ve.MAX_ANALYSIS_SECONDS},
    }


def test_cli_reports_a_fixed_error(monkeypatch, capsys):
    def refuse(_args):
        raise ve.ExportError("CHECKPOINT_MISMATCH", "checkpoint is for a different program")

    monkeypatch.setattr(ve, "execute", refuse)
    monkeypatch.setattr("sys.argv", ["reader", "export-verbose", "/sample/x", "--output", "/artifacts/x", "--resume"])
    assert cli.main() == 1
    output = json.loads(capsys.readouterr().out)
    assert answers.check(output) == {
        "schema": "spt.answer/1", "data_schema": "spt.program-export/1", "status": "error", "gaps": [], "next": None, "data": None,
        "error": {"code": "CHECKPOINT_MISMATCH", "message": "checkpoint is for a different program", "retry": "no"}}


def watched(monkeypatch, capfd, env, *more, name="export", terminal=True, term="dumb"):
    """Run the command, by default on a terminal that can't draw. Return the exit code, stdout and the lines of stderr."""
    monkeypatch.setenv("TERM", term)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: terminal)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: terminal)
    monkeypatch.setattr("sys.argv", ["reader", "export-verbose", str(env.binary), "--output", str(env.tmp / name),
                                     "--scratch-dir", str(env.tmp / "scratch"), "--checkpoint-every", "2", *more])
    monkeypatch.setenv("HOME", "/")
    # A finished run ignores stops until its process ends. Here the process goes on with other tests.
    monkeypatch.setattr(ve, "SCREEN", None)
    before = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        code = cli.main()
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
    out, err = capfd.readouterr()
    return code, out, err.splitlines()


def test_a_person_gets_a_line_for_each_phase_and_a_table(env, monkeypatch, capfd):
    monkeypatch.setattr(ve.local_batch, "default_heap_mb", lambda: 6000)
    code, out, lines = watched(monkeypatch, capfd, env)
    assert {e["GHIDRA_HEADLESS_MAXMEM"] for e in env.environments} == {"6000M"}
    assert code == 0 and re.fullmatch(r"It uses [12] of [0-9]+ CPU cores \(--cores\)(, .*)?\.", lines.pop(0))
    # The stand-in for the program is no ELF file, and SPT says so before Ghidra starts.
    assert lines[:3] == [f"Program: a kind of file that SPT doesn't know ({len(DATA)} bytes).", "Facts: not known (SPT reads them only from ELF files).",
                         f"{ve.exported_by()} exports it."]
    assert lines[3:] == [
        "Part 1 of 3. Ghidra analyzes sample with up to 6000 MiB of memory (--heap-mb). A large program can take hours or "
        "days. Ctrl+C saves what is done, and the same command with --resume goes on with it. There is no time limit.",
        "Part 2 of 3. Exporting. You can stop with Ctrl+C and go on later with the same command and --resume. "
        "There is no time limit.",
        "Part 3 of 3. Checking the saved files for damage."]
    manifest = json.loads((env.tmp / "export/manifest.json").read_bytes())
    rows = {line[:line.index("  ")]: line.split()[-3:] for line in out.splitlines()[2:] if "  " in line}
    assert out.startswith("Exported sample. This run took 0:0") and "{" not in out and str(env.tmp / "export") in out
    for kind, count in manifest["counts"].items():
        assert rows[ve.NAMES[kind].capitalize()] == [str(count[key]) for key in ("total", "timed_out", "error")]
    for part in manifest["derived"]:
        assert ve.NAMES[part["kind"]].capitalize() in rows


def test_a_terminal_that_can_draw_gets_steps_and_the_result(env, monkeypatch, capfd):
    monkeypatch.setenv("COLUMNS", "100")
    code, out, lines = watched(monkeypatch, capfd, env, term="xterm")
    shown = re.sub(r"[ ]+", " ", re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", "\n".join(lines)))
    manifest = json.loads((env.tmp / "export/manifest.json").read_bytes())
    assert (code, out) == (0, "") and "GHIDRA EXPORT" in shown and "\x1b[?25h" in "\n".join(lines)
    assert "\n + Load the program into Ghidra" in shown.replace("✓", "+") and "Check the saved files for damage" in shown
    for kind, count in manifest["counts"].items():
        name = ve.NAMES[kind]
        assert f"\n {name[:1].upper()}{name[1:]} {count['total']} " in shown
    assert str(env.tmp / "export") in shown

    code, out, lines = watched(monkeypatch, capfd, env, term="xterm")
    shown = " ".join(lines)
    assert (code, out) == (1, "") and "EXPORT NOT FINISHED" in shown and "TARGET_EXISTS" in shown and "\x1b[?25h" in shown


def test_a_program_gets_one_answer_and_then_the_table_on_stderr(env, monkeypatch, capfd):
    code, out, lines = watched(monkeypatch, capfd, env, terminal=False)
    assert code == 0 and out.count("\n") == 1 and answers.check(json.loads(out))["data"]["state"] == "complete"
    end = next(at for at, line in enumerate(lines) if line.startswith("Exported sample."))
    beats = [answers.check(json.loads(line)) for line in lines[:end]]
    assert [told["status"] for told in beats] == ["running"] * 7 + [json.loads(out)["status"]] and beats[-1]["gaps"] == json.loads(out)["gaps"]
    assert [told["data"]["phase"] for told in beats] == ["analysis", "analysis", "export", "checking", "checking", "checking", "checking", "finished"]
    assert json.loads((env.tmp / "export/manifest.json").read_bytes())["options"]["heartbeat_seconds"] == 30


@pytest.mark.parametrize("terminal", [True, False])
def test_a_person_reads_why_an_export_failed(env, monkeypatch, capfd, terminal):
    (env.tmp / "export").mkdir()
    code, out, lines = watched(monkeypatch, capfd, env, terminal=terminal)
    why = "The export did not finish. TARGET_EXISTS: --output already exists; use --resume or a new name"
    if terminal:
        assert (code, out, len(lines)) == (1, why + "\n", 1)
    else:
        assert code == 1 and json.loads(out)["error"]["code"] == "TARGET_EXISTS" and lines == [why]


def test_progress_comes_often_at_first_and_shows_no_control_characters(capfd):
    screen = ve.Screen(args(SimpleNamespace(binary=Path("a\x1b[2Jb"), tmp=Path("/x"))))
    watch = ve.Watch(Path("/x"))

    def show(phase, elapsed, progress, step=None):
        screen.show({"phase": phase, "elapsed_seconds": elapsed, "step": watch._step(phase, progress, step)})

    progress = {"kind": "function", "done": {"function": 1234}, "totals": {"function": 5000}, "timed_out_this_run": 2,
                "errors_this_run": 0,
                "slow": [{"id": "function:1", "name": "evil\x1b[31m\n", "elapsed_ms": 45000, "limit_ms": 120000, "doing": "result", "tries": 1, "try": "first", "bytes": 9}]}
    for elapsed in range(0, 4000):
        show("export" if elapsed else "analysis", elapsed, progress)
    lines = capfd.readouterr().err.splitlines()
    assert lines[2] == ("  0:06  decompiling the functions: 1,234 of 5,000 done (24%), 2 timed out in this run, "
                        "evil\\u{1b}[31m  (9 bytes) for 0:45: SPT works on the result. SPT gives up at 2:00")
    assert lines[3].startswith("  0:11 ") and 130 < len(lines) < 145 and "\x1b" not in "".join(lines)
    show("checking", 5000, None, {"step": "check"})
    show("checking", 5005, None, {"step": "check", "done": 10, "total": 2000})
    show("checking", 5400, None, {"step": "global_access", "done": None, "total": None})
    show("checking", 5900, None, {"step": "pointer_access", "done": 30, "total": 90})
    assert capfd.readouterr().err.splitlines() == [
        "Part 3 of 3. Checking the saved files for damage.", "  1:23:25  10 of 2,000 records (0%)",
        "  1:30:00  working out who uses each global",
        "  1:38:20  working out who uses the memory that globals point to: 30 of 90 functions (33%)"]


def test_every_step_of_ghidra_is_told_in_one_form(tmp_path, monkeypatch, capfd):
    now = [100.0]
    monkeypatch.setattr(ve.time, "monotonic", lambda: now[0])
    live = tmp_path / "step.json"
    watch = ve.Watch(tmp_path, started=100.0, limits={"analysis": 3600})
    watch.launch(live)

    def step(phase, later=0, **says):
        now[0] += later
        if says:
            live.write_text(json.dumps(says))
        return watch.beat(phase)["step"]

    assert step("analysis")["text"] == "Ghidra starts and loads the program"
    first = step("analysis", 5, step="analyze", task="Stack\x1b", done=5, total=20, functions=1234)
    assert first == {"part": 1, "parts": 3, "name": "analyze", "detail": "Stack\x1b", "done": 5, "total": 20, "percent": 25,
                     "functions_found": 1234, "step_seconds": 0, "part_seconds": 5, "part_limit_seconds": 3600,
                     "text": "analysis step Stack\\u{1b} (25%), 1,234 functions found so far", "stopping": False}
    # Ghidra does not always say how far a step is, so the time shows that it goes on.
    long = step("analysis", 90, step="analyze", task="Stack\x1b", done=None, total=None, functions=1234)
    assert (long["percent"], long["step_seconds"], long["part_seconds"]) == (None, 90, 95)
    assert long["text"] == "analysis step Stack\\u{1b}, for 1:30, 1,234 functions found so far"
    # Nor does a step always end with its count. Then the percentage goes, and comes back with the next count.
    says = {"step": "analyze", "task": "Call-Fixup Installer", "functions": None, "total": 100}
    assert [step("analysis", later, done=done, **says)["percent"] for later, done in ((1, 99), (29, 99), (1, 99), (9, 100))] == [
        99, 99, None, 100]
    assert step("analysis", 1, step="save")["text"] == "Ghidra saves what it has"
    copy = step("copy", 1, step="copy", done=300, total=1200)
    assert (copy["text"], copy["part_limit_seconds"]) == ("copying the program: 300 of 1,200 blocks (25%)", None)
    switches = step("export", 1, step="switches", done=81, total=162)
    assert switches["text"] == "asking Ghidra's decompiler about switches that the analysis did not follow: 81 of 162 functions (50%)"
    listing = step("export", 1, step="list", kind="data_type", done=1, total=6)
    assert (listing["part"], listing["text"]) == (2, "counting what to export: types")
    idle = {"kind": None, "totals": {"function": 5}, "current": None}
    assert watch._step("export", {**idle, "done": {"function": 0}}, None)["text"] == "saving memory, types, strings and globals"
    assert watch._step("export", {**idle, "done": {"function": 5}}, None)["text"] == "closing the program"
    # Every line on stderr has all of it, in the form of every answer.
    assert ve.Watch(tmp_path).beat("analysis")["progress"] is None
    lines = [answers.check(json.loads(line)) for line in capfd.readouterr().err.splitlines()]
    assert len(lines) == 12 and {line["status"] for line in lines} == {"running"}
    assert lines[1]["data"]["progress"] == first and lines[1]["data"]["records"] is None


@pytest.mark.parametrize("seconds,text", [(14 * 86400, "14 days"), (86400, "1 day"), (5400, "90 minutes"), (61, "61 seconds")])
def test_a_limit_is_told_in_words(seconds, text):
    assert ve.span(seconds) == text


def test_only_a_copy_that_stands_still_is_ended(tmp_path, monkeypatch):
    """The copy can take days. Without news from the server for an hour, it ends."""
    now, live, killed = [0.0], tmp_path / "step.json", []
    monkeypatch.setattr(ve.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(ve.os, "killpg", lambda pid, number: killed.append(now[0]))

    class Child:
        pid, returncode = 4321, None
        __enter__, __exit__ = (lambda self: self), (lambda self, *_: False)

        def wait(self, timeout=None):
            if timeout is None:
                self.returncode = -9
                return -9
            now[0] += 1800
            # A block every half an hour for two days, then nothing more.
            live.write_text(json.dumps({"step": "copy", "done": min(int(now[0] / 1800), 96), "total": 200}))
            raise ve.subprocess.TimeoutExpired("ghidra", timeout)

    monkeypatch.setattr(ve.subprocess, "Popen", lambda *a, **k: Child())
    watch = ve.Watch(tmp_path)
    watch.launch(live)
    with pytest.raises(ve.ExportError, match="late"):
        ve._run_ghidra(["ghidra"], {}, tmp_path, tmp_path / "log", watch=watch, phase="copy", heartbeat_seconds=30,
                       stall_seconds=ve.COPY_STALL_SECONDS, late=ve.ExportError("TIME_LIMIT", "late"))
    assert killed == [99 * 1800]


@pytest.mark.parametrize("broken", ["file", "stderr"])
def test_a_heartbeat_that_cannot_be_written_does_not_end_the_run(env, monkeypatch, broken):
    real_replace, real_write, missed = ve._replace, os.write, []

    def replace_file(path, data):
        if broken == "file" and path.name == "heartbeat.json":
            missed.append(path)
            raise OSError(28, "No space left on device")
        return real_replace(path, data)

    def write(stream, data):
        if broken == "stderr" and stream == 2:
            missed.append(stream)
            raise BrokenPipeError
        return real_write(stream, data)

    monkeypatch.setattr(ve, "_replace", replace_file)
    monkeypatch.setattr(ve.os, "write", write)
    result = ve.run(args(env))
    assert result["state"] == "complete" and missed
    assert ("This run took" in ve.summary(result)) == (broken == "stderr")


def test_an_unexpected_failure_ends_ghidra_at_once(tmp_path, monkeypatch):
    watch = ve.Watch(tmp_path)
    monkeypatch.setattr(watch, "beat", lambda phase: 1 / 0)
    began = time.monotonic()
    with pytest.raises(ZeroDivisionError):
        ve._run_ghidra(["sleep", "60"], None, tmp_path, tmp_path / "log", watch=watch, phase="analysis",
                       heartbeat_seconds=0.1, hard_deadline=began + 60, late=ve.ExportError("TIME_LIMIT", "late"))
    assert time.monotonic() - began < 20


@pytest.mark.parametrize("old,now,says", [(b"", b"java.lang.OutOfMemoryError: Java heap space\n", "--heap-mb"),
                                          (b"java.lang.OutOfMemoryError\n", b"another fault\n", "logs/")])
def test_too_little_memory_is_told_only_for_this_run(env, monkeypatch, old, now, says):
    env.script.analysis_crash = True
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    log = env.tmp / "export/logs/analyzeHeadless.log"
    log.write_bytes(old)

    def crash(command):
        with log.open("ab") as stream:
            stream.write(now)

    monkeypatch.setattr(ve.subprocess, "Popen", lambda command, **_: FakeChild(command, crash))
    with pytest.raises(ve.ExportError, match=says) as exc:
        ve.run(args(env, resume=True))
    assert exc.value.code == "EXPORT_FAILED"


@pytest.mark.parametrize("limit,machine,heap", [
    ("max", 16000, 8000), (str(8000 << 20), 16000, 4000), (str(2 ** 63 - 4096), 16000, 8000), (None, 16000, 8000),
    (str(3000 << 20), 16000, ve.local_batch.LOW_HEAP_MB), ("max", 512000, ve.local_batch.HIGH_HEAP_MB),
    ("max", None, ve.local_batch.LOW_HEAP_MB)])
def test_without_an_option_ghidra_gets_half_of_the_memory(tmp_path, monkeypatch, limit, machine, heap):
    if limit is not None:
        (tmp_path / "limit").write_text(limit + "\n")
    if machine is not None:
        (tmp_path / "meminfo").write_text(f"MemTotal:       {machine << 10} kB\nMemFree:        1 kB\n")
    monkeypatch.setattr(ve.local_batch, "MEMORY_LIMITS", (tmp_path / "missing", tmp_path / "limit"))
    monkeypatch.setattr(ve.local_batch, "MEMINFO", tmp_path / "meminfo")
    assert ve.local_batch.default_heap_mb() == heap
    # The commands without --heap-mb, analyze and run-script, get the same.
    assert ve.local_batch._child_env(tmp_path)["GHIDRA_HEADLESS_MAXMEM"] == f"{heap}M"


@pytest.mark.parametrize("code,output", [(137, b""), (-9, b""), (0, b"java.lang.OutOfMemoryError: Java heap space\n")])
def test_a_killed_launch_does_not_throw_the_analysis_away(env, monkeypatch, code, output):
    log = env.tmp / "export/logs/analyzeHeadless.log"

    def launch(command, **options):
        def dies(_):
            with log.open("ab") as stream:
                stream.write(output)
            return code
        return FakeChild(command, dies if "-process" in command else env.script)

    with monkeypatch.context() as patch:
        patch.setattr(ve.subprocess, "Popen", launch)
        with pytest.raises(ve.ExportError) as exc:
            ve.run(args(env))
    assert exc.value.code == "EXPORT_FAILED" and "--heap-mb" in exc.value.message
    assert ("was killed" in exc.value.message) == (code != 0)
    assert ve.run(args(env, resume=True))["state"] == "complete" and env.script.analyses == 1


def test_odd_progress_files_do_not_end_an_export(tmp_path, monkeypatch, capfd):
    monkeypatch.setattr(ve, "SCREEN", ve.Screen(args(SimpleNamespace(binary=Path("a"), tmp=Path("/x")))))
    for content in ("[1]", '{"kind": "function", "totals": {"function": 5}}', '{"kind": [], "totals": {}}', "{", "7"):
        (tmp_path / ".progress.json").write_text(content)
        ve.SCREEN.phase, ve.SCREEN.next = "export", 0
        beat = ve.Watch(tmp_path).beat("export")
        assert beat["phase"] == "export" and (beat["step"] is None or beat["step"]["done"] is None)
    live = tmp_path / "step.json"
    for content in ("[1]", '{"step": 5}', '{"step": "analyze", "task": 7, "done": "x", "total": 0, "functions": -1}', "{", "7"):
        live.write_text(content)
        watch = ve.Watch(tmp_path)
        watch.launch(live)
        step = watch.beat("analysis")["step"]
        assert step["done"] is step["percent"] is step["functions_found"] is step["detail"] is None and step["text"]


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_stop_while_it_checks_says_how_to_go_on(env, monkeypatch, capfd, number):
    finalize = ve.finalize
    monkeypatch.setattr(ve, "finalize", lambda *a, **k: signal.raise_signal(number))
    code, out, lines = watched(monkeypatch, capfd, env)
    assert code == 1 and beat(env.tmp / "export")["phase"] == "stopped" and lines[-1] == "Part 3 of 3. Checking the saved files for damage."
    assert out == "The export did not finish. STOPPED: stopped by a signal; rerun with --resume to continue\n"
    monkeypatch.setattr(ve, "finalize", finalize)
    code, out, _ = watched(monkeypatch, capfd, env, "--resume")
    assert code == 0 and out.startswith("Exported sample. This run took ")


def test_the_table_counts_what_failed_and_only_the_selected_kinds(env, monkeypatch, capfd):
    env.script.slow, env.script.undecompiled = {1}, {2}
    code, out, _ = watched(monkeypatch, capfd, env, "--kinds", "functions")
    manifest = json.loads((env.tmp / "export/manifest.json").read_bytes())
    row = next(line.split() for line in out.splitlines() if line.startswith("Functions "))
    assert code == 0 and row[1:] == [str(manifest["counts"]["function"]["total"]), "1", "0"]
    assert "Ran out of time: function_1." in out and "Functions without decompiled C: 1." in out and "\nStrings " not in out



def test_times_are_written_as_days_and_the_older_names_still_work():
    parser = argparse.ArgumentParser()
    ve.arguments(parser.add_subparsers(dest="task"))
    for names in (("--timeout", "--analysis-timeout", "--function-timeout", "--heartbeat-interval"),
                  ("--total-seconds", "--analysis-seconds", "--function-seconds", "--heartbeat-seconds")):
        values = [word for pair in zip(names, ("30d", "259200", "1.5", "1m")) for word in pair]
        parsed = parser.parse_args(["export-verbose", "/sample/x", "--output", "/artifacts/x", *values])
        assert (parsed.total_seconds, parsed.analysis_seconds) == (30 * 86400, 259200)
        assert (parsed.function_seconds, parsed.heartbeat_seconds) == (1.5, 60)


def test_the_settings_of_a_project_are_next_to_the_program_or_the_export(tmp_path):
    parser = argparse.ArgumentParser()
    section = ve.arguments(parser.add_subparsers(dest="task"))
    (tmp_path / "program").mkdir()
    (tmp_path / "program/spt.toml").write_text('[ghidra-export]\nanalysis-timeout = "30d"\nheap-mb = 16000\n')
    (tmp_path / "spt.toml").write_text('[ghidra-export]\nfunction-timeout = "10m"\n')

    def parse(*argv):
        return ve.spt_settings.parse(parser, ["export-verbose", *argv, "--output", str(tmp_path / "out")],
                                     {"export-verbose": section}, folder=ve.settings_folder, command="task")

    local = parse(str(tmp_path / "program/x"))
    assert (local.analysis_seconds, local.heap_mb, local.function_seconds) == (30 * 86400, 16000, 120)
    ve.check_options(local)


def test_the_settings_for_a_saved_program_are_next_to_the_export(tmp_path):
    parser = argparse.ArgumentParser()
    section = ve.arguments(parser.add_subparsers(dest="task"))
    (tmp_path / "spt.toml").write_text('[ghidra-export]\nfunction-timeout = "10m"\n')
    saved = ve.spt_settings.parse(
        parser, ["export-verbose", "--repository", "r", "--path", "/x", "--revision", "1", "--output", str(tmp_path / "out")],
        {"export-verbose": section}, folder=ve.settings_folder, command="task")
    assert saved.function_seconds == 600


@pytest.mark.parametrize("says,free", [(b"java.io.IOException: No space left on device\n", 50 << 20), (b"", 1000)])
def test_a_full_disk_is_named_and_does_not_throw_the_analysis_away(env, monkeypatch, says, free):
    log = env.tmp / "export/logs/analyzeHeadless.log"
    usage = SimpleNamespace(free=1 << 40, total=1 << 41)

    def launch(command, **options):
        def dies(_):
            with log.open("ab") as stream:
                stream.write(says)
            usage.free = free
        return FakeChild(command, dies if "-process" in command else env.script)

    with monkeypatch.context() as patch:
        patch.setattr(ve.subprocess, "Popen", launch)
        patch.setattr(ve.shutil, "disk_usage", lambda folder: usage)
        with pytest.raises(ve.ExportError, match="disk is full at .*export") as exc:
            ve.run(args(env))
    assert exc.value.code == "EXPORT_FAILED"
    assert ve.run(args(env, resume=True))["state"] == "complete" and env.script.analyses == 1


def test_an_analysis_that_was_not_saved_fails_at_once(env, monkeypatch):
    log = env.tmp / "export/logs/analyzeHeadless.log"

    def launch(command, **options):
        def unsaved(line):
            env.script(line)
            log.write_bytes(b"INFO  REPORT: Save failed for: /a (HeadlessAnalyzer)\n")
        return FakeChild(command, unsaved)

    with monkeypatch.context() as patch:
        patch.setattr(ve.subprocess, "Popen", launch)
        with pytest.raises(ve.ExportError, match="could not save its analysis"):
            ve.run(args(env))
    assert ve.run(args(env, resume=True))["state"] == "complete" and env.script.analyses == 2


@pytest.mark.parametrize("log,code,says", [
    (b"java.lang.OutOfMemoryError\n", 1, "ran out of"), (b"", 137, "was killed"), (b"x\n", 1, "disk is full"),
    (b"java.lang.OutOfMemoryError\nNo space left on device\n", 1, "disk is full")])
def test_little_free_space_does_not_hide_a_known_reason(tmp_path, monkeypatch, log, code, says):
    monkeypatch.setattr(ve.shutil, "disk_usage", lambda folder: SimpleNamespace(free=1000, total=1 << 30))
    (tmp_path / "log").write_bytes(log)
    assert says in ve.why_failed("another fault", code, tmp_path / "log", 0, 2048, folders=(tmp_path,))
    # Such a file system does not say its size.
    monkeypatch.setattr(ve.shutil, "disk_usage", lambda folder: SimpleNamespace(free=0, total=0))
    assert ve.full_disk(tmp_path / "log", 0, (tmp_path,), logged=False) is None


def test_a_wait_for_room_does_not_run_into_the_time_limit(tmp_path, monkeypatch):
    watch = ve.Watch(None, run_started="now", started=time.monotonic())
    live = tmp_path / "live.json"
    live.write_text(json.dumps({"step": "room", "task": "6 MiB, and 3 MiB is free"}))
    watch.launch(live)
    code = ve._run_ghidra(["sleep", "0.5"], None, tmp_path, tmp_path / "log", watch=watch, phase="analysis",
                          heartbeat_seconds=0.1, hard_deadline=time.monotonic(), late=ve.ExportError("TIME_LIMIT", "late"))
    assert code == 0
    # But a Ghidra that hangs after the wait still ends.
    monkeypatch.setattr(ve, "ANALYSIS_GRACE_SECONDS", 0.3)
    hangs = f"sleep 0.4; echo '{{\"step\": \"save\"}}' > {live}; exec sleep 30"
    with pytest.raises(ve.ExportError, match="late"):
        ve._run_ghidra(["sh", "-c", hangs], None, tmp_path, tmp_path / "log", watch=watch, phase="analysis",
                       heartbeat_seconds=0.1, hard_deadline=time.monotonic(), late=ve.ExportError("TIME_LIMIT", "late"))


def test_an_export_without_room_for_the_file_does_not_start(env, monkeypatch):
    monkeypatch.setattr(ve.shutil, "disk_usage", lambda folder: SimpleNamespace(free=1000, total=1 << 30))
    with pytest.raises(ve.ExportError, match="too little free disk space"):
        ve.run(args(env))
    assert not (env.tmp / "export").exists()


def test_a_wait_for_room_is_shown_at_once(tmp_path, monkeypatch, capfd):
    monkeypatch.setattr(ve, "SCREEN", ve.Screen(args(SimpleNamespace(binary=Path("a"), tmp=Path("/x")))))
    watch = ve.Watch(tmp_path, run_started="now", started=time.monotonic())
    watch.beat("analysis")
    live = tmp_path / "live.json"
    watch.launch(live)
    live.write_text(json.dumps({"step": "room", "task": "6 MiB, and 3 MiB is free"}))
    assert watch.beat("analysis")["step"]["name"] == "room"
    assert "needs 6 MiB, and 3 MiB is free" in capfd.readouterr().err


@pytest.mark.parametrize("asked,machine,allowed,quota,memory,used,says", [
    ("half", 8, 8, "max 100000", 64000, 4, ""), ("half", 8, 8, "300000 100000", 64000, 3, ""),
    ("half", 1, 1, "max 100000", 64000, 1, ""), ("all", 32, 32, "max 100000", 64000, 32, ""),
    ("all", 8, 6, "50000 100000", 64000, 1, ""), ("24", 32, 32, "max 100000", 64000, 24, ""),
    ("99", 32, 32, "max 100000", 64000, 32, "all that it may use"), ("all", 32, 32, "max 100000", 5000, 3, "fit in memory"),
    ("all", 32, 32, "max 100000", 1000, 1, "fit in memory"), ("all", 4, 4, "nonsense", 0, 4, "")])
def test_the_cores_fit_the_machine_the_container_and_the_memory(
        tmp_path, monkeypatch, asked, machine, allowed, quota, memory, used, says):
    (tmp_path / "cpu.max").write_text(quota + "\n")
    monkeypatch.setattr(machine_cores, "CGROUP", tmp_path)
    monkeypatch.setattr(machine_cores, "PROC", tmp_path)
    monkeypatch.setattr(machine_cores.os, "cpu_count", lambda: machine)
    monkeypatch.setattr(machine_cores.os, "sched_getaffinity", lambda _: set(range(allowed)))
    plan = ve.cores.plan(asked, memory, 4096)
    assert plan.cores == used and plan.says().startswith(f"It uses {used} of {machine} CPU cores (--cores)") and says in plan.says()


@pytest.mark.parametrize("asked,memory,analysis", [("all", 8000, 1), ("all", 32000, 11), ("16", 32000, 16), ("all", 0, 32)])
def test_ghidras_analysis_gets_fewer_cores_where_memory_is_short(tmp_path, monkeypatch, asked, memory, analysis):
    monkeypatch.setattr(machine_cores, "CGROUP", tmp_path)
    monkeypatch.setattr(machine_cores, "PROC", tmp_path)
    monkeypatch.setattr(machine_cores.os, "cpu_count", lambda: 32)
    monkeypatch.setattr(machine_cores.os, "sched_getaffinity", lambda _: set(range(32)))
    plan = ve.cores.plan(asked, memory, 4096)
    assert plan.analysis == analysis
    assert ("because of the memory" in plan.says()) == (plan.analysis < plan.cores)
    assert plan.says(export=False).startswith(f"It uses {plan.analysis} of 32 ")


@pytest.mark.parametrize("text", ["0", "-1", "most", "1.5", ""])
def test_cores_must_be_a_number_half_or_all(text):
    with pytest.raises(argparse.ArgumentTypeError):
        ve.spt_settings.cores(text)


def test_an_older_limit_of_the_container_counts_too(tmp_path, monkeypatch):
    (tmp_path / "cpu").mkdir()
    (tmp_path / "cpu/cpu.cfs_quota_us").write_text("200000\n")
    (tmp_path / "cpu/cpu.cfs_period_us").write_text("100000\n")
    monkeypatch.setattr(machine_cores, "CGROUP", tmp_path)
    monkeypatch.setattr(machine_cores, "PROC", tmp_path)
    assert machine_cores._cpu_limit() == 2
    (tmp_path / "cpu/cpu.cfs_quota_us").write_text("-1\n")
    assert machine_cores._cpu_limit() is None


@pytest.mark.parametrize("break_it", [None, "json", "schema", "twice"])
def test_the_check_finds_the_same_with_helpers(env, monkeypatch, break_it):
    """With one core and with several, a good export gives the same manifest, and a bad one the same error."""
    monkeypatch.setattr(ve, "CHUNK_BYTES", 100)
    ve.run(args(env))
    output = env.tmp / "export"
    checkpoint = json.loads((output / "checkpoint.json").read_bytes())
    if break_it:
        part = next(part for part in checkpoint["parts"] if part["records"] > 1)
        lines = (output / part["path"]).read_bytes().splitlines(keepends=True)
        lines[-1] = {"json": b"{\n", "schema": b'{"kind": "function"}\n', "twice": lines[0]}[break_it]
        text = b"".join(lines)
        (output / part["path"]).write_bytes(text)
        part.update(bytes=len(text), sha256=hashlib.sha256(text).hexdigest())
        (output / "checkpoint.json").write_text(json.dumps(checkpoint))
    program = {"name": "sample", "sha256": "0" * 64, "size": 1}
    options = json.loads((output / "manifest.json").read_bytes())["options"]
    found = []
    for cores in (1, 3):
        try:
            ve.finalize(output, expected=checkpoint["identity"], options={**options, "cores": cores}, program=program)
            manifest = json.loads((output / "manifest.json").read_bytes())
            found.append({key: manifest[key] for key in ("counts", "parts", "derived", "timeouts", "errors", "decompile_errors")})
        except ve.ExportError as exc:
            found.append((exc.code, exc.message))
    assert found[0] == found[1] and isinstance(found[0], tuple) == bool(break_it)


def killed_check(kind, lines):
    os.kill(os.getpid(), signal.SIGKILL)


def test_a_killed_helper_ends_the_check_and_says_so(env, monkeypatch):
    monkeypatch.setattr(ve, "CHUNK_BYTES", 100)
    real = ve._check_lines

    def late(*_):
        raise AssertionError("the check hangs")

    monkeypatch.setattr(ve, "_check_lines", killed_check)
    monkeypatch.setattr(ve.cores, "plan", lambda *_: ve.cores.Plan(3, 3, 0, 3, ""))
    before = signal.signal(signal.SIGALRM, late)
    signal.alarm(20)
    try:
        with pytest.raises(ve.ExportError, match="fewer --cores"):
            ve.run(args(env))
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)
    monkeypatch.setattr(ve, "_check_lines", real)
    assert ve.run(args(env, resume=True))["state"] == "complete"


def test_without_helpers_the_export_checks_alone(env, monkeypatch):
    def refuse(*_, **__):
        raise OSError("no /dev/shm")

    monkeypatch.setattr(ve, "CHUNK_BYTES", 100)
    monkeypatch.setattr(ve, "ProcessPoolExecutor", refuse)
    assert ve._helpers(4, 10_000) is None and ve.run(args(env))["state"] == "complete"


# ---- Gaps -----------------------------------------------------------------------------------------


def with_gaps(env, slow=(1, 4), undecompiled=(2,)):
    env.script.slow, env.script.undecompiled = set(slow), set(undecompiled)
    result = ve.run(args(env))
    env.script.slow, env.script.undecompiled = set(), set()
    return result


def refill(env, function_seconds=600.0, **more):
    return ve.run(args(env, file=None, fill_gaps=True, function_seconds=function_seconds, **more))


def test_an_export_with_gaps_keeps_its_analysis_and_says_how_to_fill_them(env):
    result = with_gaps(env)
    root = env.tmp / "export"
    assert (root / "project").is_dir()
    assert result["fill_gaps"] == ["export-verbose", "--output", str(root), "--fill-gaps", "--function-timeout", "10m"]
    assert "--fill-gaps --function-timeout 10m" in ve.summary(result)
    clean = ve.run(args(env, "clean"))
    assert clean["fill_gaps"] is None and "--fill-gaps" not in ve.summary(clean) and not (env.tmp / "clean/project").exists()


def test_filling_the_gaps_gives_the_export_without_them(env):
    with_gaps(env)
    ve.run(args(env, "clean"))
    analyses = env.script.analyses
    result = refill(env)
    root = env.tmp / "export"
    manifest, joined = records(root)
    whole, wanted = records(env.tmp / "clean")
    assert joined == wanted and manifest["parts"] == whole["parts"] and manifest["derived"] == whole["derived"]
    assert manifest["timeouts"] == manifest["errors"] == manifest["decompile_errors"] == []
    # Only the missing ones, from the analysis that was there.
    assert env.script.asked == {("function", f"function:{n:08x}") for n in (1, 2, 4)} and env.script.analyses == analyses
    assert manifest["runs"][-1]["gaps"] == {
        "items": 3, "filled": 3, "timed_out": 0, "out_of_memory": 0, "limit_seconds": 600} and manifest["options"]["function_seconds"] == 600
    assert manifest["identity"] == whole["identity"] and len(manifest["runs"]) == 2
    assert result["fill_gaps"] is None and not (root / "project").exists() and not (root / "gaps").exists()
    assert ve.load_checkpoint(root)["parts"] == manifest["parts"]
    # Once more is refused and changes nothing.
    before = snapshot(root)
    with pytest.raises(ve.ExportError) as exc:
        refill(env)
    assert exc.value.code == "ALREADY_COMPLETE" and snapshot(root) == before


def test_what_fails_again_stays_listed_and_a_better_record_is_not_lost(env):
    with_gaps(env)
    env.script.slow = {2, 4}
    result = refill(env)
    root = env.tmp / "export"
    manifest, joined = records(root)
    assert [item["id"] for item in manifest["timeouts"]] == ["function:00000004"]
    # Function 2 had everything but its C. This time it ran out of time, which has nothing.
    assert [item["id"] for item in manifest["decompile_errors"]] == ["function:00000002"]
    rows = [json.loads(line) for line in joined["function"].splitlines()]
    assert rows[1]["status"] == "complete" and rows[2]["disassembly"] and rows[4]["status"] == "timed_out"
    assert manifest["runs"][-1]["gaps"] == {
        "items": 3, "filled": 1, "timed_out": 2, "out_of_memory": 0, "limit_seconds": 600}
    assert (root / "project").is_dir() and result["fill_gaps"][-1] == "50m"
    env.script.slow = set()
    assert refill(env)["fill_gaps"] is None
    ve.run(args(env, "clean"))
    assert records(root)[1] == records(env.tmp / "clean")[1]


def test_ctrl_c_between_two_launches_is_a_stop(env, monkeypatch):
    real = ve.write_early_checkpoint

    def interrupted(*given, state, **more):
        real(*given, state=state, **more)
        if state == "analyzed":
            raise KeyboardInterrupt

    monkeypatch.setattr(ve, "write_early_checkpoint", interrupted)
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env))
    assert exc.value.code == "STOPPED" and beat(env.tmp / "export", "error")["phase"] == "stopped"
    monkeypatch.setattr(ve, "write_early_checkpoint", real)
    assert ve.run(args(env, resume=True))["state"] == "complete"


def test_a_second_ctrl_c_does_not_cost_the_last_heartbeat(env, monkeypatch):
    real, beats = ve.write_early_checkpoint, ve.Watch.beat

    def interrupted(*given, state, **more):
        real(*given, state=state, **more)
        if state == "analyzed":
            raise KeyboardInterrupt

    def pressed_again(watch, phase, **more):
        if phase == "stopped":
            signal.raise_signal(signal.SIGINT)
            signal.raise_signal(signal.SIGTERM)
        return beats(watch, phase, **more)

    monkeypatch.setattr(ve, "write_early_checkpoint", interrupted)
    monkeypatch.setattr(ve.Watch, "beat", pressed_again)
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env))
    assert exc.value.code == "STOPPED" and beat(env.tmp / "export", "error")["phase"] == "stopped"


@pytest.mark.parametrize("after,phase", [("_finish", "stopped"), ("conclude", "finished")])
def test_ctrl_c_at_the_very_end_says_that_the_export_is_complete(env, monkeypatch, capfd, after, phase):
    real = getattr(ve, after)

    def interrupted(*given, **more):
        real(*given, **more)
        raise KeyboardInterrupt

    monkeypatch.setattr(ve, after, interrupted)
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env))
    assert exc.value.code == "STOPPED" and exc.value.message.startswith(gaps.WHOLE_EXPORT) and "--resume" not in exc.value.message
    phases = [json.loads(row)["data"]["phase"] for row in capfd.readouterr().err.splitlines() if row.startswith("{")]
    assert beat(env.tmp / "export")["phase"] == phase and sum(name in ("finished", "stopped", "failed") for name in phases) == 1


def test_a_fault_of_the_reader_in_a_refill_ends_the_heartbeat(env, monkeypatch):
    with_gaps(env)

    def broken(args, output, watch, items=None):
        watch.beat("export")
        raise ValueError

    monkeypatch.setattr(gaps, "_fill", broken)
    with pytest.raises(ValueError):
        refill(env)
    assert beat(env.tmp / "export", "error")["phase"] == "failed"


def test_a_stopped_refill_leaves_the_export_whole_and_goes_on(env):
    with_gaps(env)
    root = env.tmp / "export"
    before = {name: data for name, data in snapshot(root).items() if name.startswith(("records", "manifest", "checkpoint", "derived"))}
    env.script.crash_after = 2
    with pytest.raises(ve.ExportError) as exc:
        refill(env)
    assert "--fill-gaps" in exc.value.message and "resume" not in exc.value.message
    assert before == {name: data for name, data in snapshot(root).items() if name in before}
    refill(env)
    # The first of the two was in the last checkpoint of the stopped run. The other one may be half written.
    assert env.script.asked == {("function", f"function:{n:08x}") for n in (2, 4)}
    ve.run(args(env, "clean"))
    assert records(root)[1] == records(env.tmp / "clean")[1] and not (root / "gaps").exists()


@pytest.mark.parametrize("stopped", [None, "_make_parts", "_put_in_place"])
def test_filling_an_export_of_an_earlier_version_adds_the_facts_and_keeps_who_made_it(env, monkeypatch, stopped):
    """That version noted neither. The fill reads the file that Ghidra keeps, and a stop after it must not lose what it said."""
    env.script.debug_info_used = False
    with_gaps(env)
    root = env.tmp / "export"
    for name in ("manifest.json", "checkpoint.json"):
        data = json.loads((root / name).read_bytes())
        data["program"].pop("facts", None)
        data["program"].pop("debug_info_used", None)
        data.get("tools", {}).pop("spt", None)
        (root / name).write_bytes(ve.canonical(data) + b"\n")
    env.script.original = b"\x7fELF"
    if stopped:
        with monkeypatch.context() as patch, pytest.raises(ve.ExportError):
            patch.setattr(gaps, stopped, lambda *_, **__: (_ for _ in ()).throw(ve.ExportError("STOPPED", "")))
            refill(env)
        env.script.original = None
    refill(env)
    manifest = json.loads((root / "manifest.json").read_bytes())
    assert manifest["program"]["facts"]["format"] == "ELF" and manifest["program"]["facts"]["debug_info"]["used"] is False
    assert manifest["tools"]["spt"] is None


def test_a_program_whose_file_ghidra_has_not_kept_has_no_facts(tmp_path, monkeypatch):
    watch = ve.Watch(tmp_path)
    watch.original = tmp_path / "original"
    watch.original.touch()
    shown = []
    monkeypatch.setattr(ve, "SCREEN", SimpleNamespace(facts=shown.append))
    watch.know()
    assert watch.facts is None and shown == [None] and watch.original is None and not (tmp_path / "original").exists()


class Killed(BaseException):
    pass


def kill_at(monkeypatch, root, call, only=lambda: True):
    """Stop before the given change to a file or folder of the export. A deleted folder counts once for each file in it."""
    count = [0]
    for name in ("replace", "unlink", "rmdir", "mkdir"):
        def changed(*places, real=getattr(os, name), **options):
            if (options.get("dir_fd") is not None or str(places[0]).startswith(str(root))) and only():
                if "heartbeat" not in str(places[0]):
                    count[0] += 1
                    if count[0] == call:
                        raise Killed
            return real(*places, **options)

        monkeypatch.setattr(os, name, changed)
    return count


def kept(root):
    return {name: data for name, data in snapshot(root).items() if name.startswith(("records", "manifest", "checkpoint", "derived"))}


@pytest.mark.parametrize("stopped_before", [False, True])
@pytest.mark.parametrize("again", [set(), {4}])
def test_a_kill_at_any_change_leaves_the_export_whole_or_is_finished_by_the_next_run(env, monkeypatch, tmp_path, again, stopped_before):
    with_gaps(env)
    root, first = env.tmp / "export", env.tmp / "first"
    if stopped_before:
        env.script.crash_after = 2
        with pytest.raises(ve.ExportError):
            refill(env)
    shutil.copytree(root, first)
    ve.run(args(env, "clean"))
    before, wanted = kept(root), records(env.tmp / "clean")[1]
    for call in range(1, 200):
        shutil.rmtree(root)
        shutil.copytree(first, root)
        env.script.slow = again
        with monkeypatch.context() as patch:
            count = kill_at(patch, root, call)
            with suppress(Killed):
                refill(env)
        if count[0] < call:
            break
        if not (root / "gaps/ready.json").exists() and not (root / "gaps-done").exists():
            assert kept(root) == before or not (root / "gaps").exists(), call
        elif not (root / "manifest.json").exists():
            with pytest.raises(ve.ExportError, match="--fill-gaps"):
                ve.run(args(env, resume=True))
        env.script.slow = set()
        # One run ends what was begun, and another one fills what that one was not asked to try.
        for _ in range(2):
            try:
                refill(env)
            except ve.ExportError as exc:
                assert exc.code == "ALREADY_COMPLETE", (call, exc.message)
        assert records(root)[1] == wanted, call
        assert not [name for name in ("gaps", "gaps-done", "project") if (root / name).exists()], call
    assert call > 20


def test_a_damaged_new_part_is_dropped_and_the_old_export_stays(env, monkeypatch):
    with_gaps(env)
    root = env.tmp / "export"
    before = kept(root)
    with monkeypatch.context() as patch:
        kill_at(patch, root, 1, only=lambda: (root / "gaps/ready.json").exists())
        with pytest.raises(Killed):
            refill(env)
    part = root / "gaps/new/records/function-00001.jsonl"
    part.write_bytes(part.read_bytes()[:-50])
    with pytest.raises(ve.ExportError, match="run the same command again"):
        refill(env)
    assert kept(root) == before and not (root / "gaps").exists()
    assert refill(env)["fill_gaps"] is None


def test_search_knows_a_stopped_run_from_one_at_work(env, monkeypatch):
    with_gaps(env)
    root, whole = env.tmp / "export", env.tmp / "whole"
    assert not search_jobs.stopped(env.tmp, "export")
    shutil.copytree(root, whole)
    with monkeypatch.context() as patch:
        kill_at(patch, root, 2, only=lambda: not (root / "manifest.json").exists())
        with pytest.raises(Killed):
            refill(env)
    # What a run leaves when it is killed between two parts. The SQLite file still has the export as it was, but one of 1.0 has none.
    assert not (root / "manifest.json").exists() and (root / "gaps/ready.json").exists() and search_jobs.problems(env.tmp)[0] == []
    (root / "export.sqlite").unlink()
    assert search_jobs.problems(env.tmp)[0] == ["export"]
    # Until its last sign is old, it can also be at work.
    def aged(folder, **seconds):
        for name, old in seconds.items():
            os.utime(folder / f"{name}.json", (time.time() - old,) * 2)
        return search_jobs.stopped(env.tmp, folder.name)

    assert not aged(root, heartbeat=5, checkpoint=700) and not aged(root, heartbeat=700, checkpoint=5) and aged(root, heartbeat=700, checkpoint=700)
    # The end of the run before says nothing about the fill, also as 1.0 wrote it.
    for told in ((whole / "heartbeat.json").read_text(), '{"phase": "finished"}', "[1]", ""):
        (root / "heartbeat.json").write_text(told)
        assert not aged(root, heartbeat=5, checkpoint=700) and aged(root, heartbeat=700, checkpoint=700)
    (root / "heartbeat.json").unlink()
    assert not aged(root, checkpoint=5) and aged(root, checkpoint=700)
    # A finished export that somebody copies with its times has no manifest for a moment, and before that no heartbeat.
    (whole / "manifest.json").unlink()
    assert not aged(whole, heartbeat=9000, checkpoint=9000) and not search_jobs.stopped(env.tmp, "none")
    (whole / "heartbeat.json").write_text('{"phase": "finished"}')
    assert not aged(whole, heartbeat=9000, checkpoint=9000)
    (whole / "heartbeat.json").unlink()
    assert not aged(whole, checkpoint=9000)
    env.script.crash_after = 1
    with pytest.raises(ve.ExportError):
        ve.run(args(env, "failed", heartbeat_seconds=3600))
    failed = env.tmp / "failed"
    assert search_jobs.stopped(env.tmp, "failed")
    # A checkpoint after the error is from the next run. With a heartbeat each hour, 15 minutes without one say nothing.
    assert not aged(failed, heartbeat=9000, checkpoint=5)
    (failed / "heartbeat.json").write_text('{"phase": "export"}')
    assert not aged(failed, heartbeat=900, checkpoint=9000) and aged(failed, heartbeat=11000, checkpoint=11000)
    (failed / "heartbeat.json").write_text('{"phase": "stopped"}')
    assert aged(failed, heartbeat=1, checkpoint=2)
    # A folder that nobody may enter, or a drive with an error, says nothing, and takes no other answer with it.
    real = Path.stat

    def refused(path, **options):
        if path.parent == failed:
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, **options)

    monkeypatch.setattr(Path, "stat", refused)
    assert not search_jobs.stopped(env.tmp, "failed")


def test_another_ghidra_does_not_finish_a_stopped_change(env, monkeypatch):
    with_gaps(env)
    root = env.tmp / "export"
    with monkeypatch.context() as patch:
        kill_at(patch, root, 2, only=lambda: (root / "gaps/ready.json").exists())
        with pytest.raises(Killed):
            refill(env)
    with monkeypatch.context() as patch:
        patch.setattr(ve, "_ghidra_version", lambda: "13.0")
        with pytest.raises(ve.ExportError) as exc:
            refill(env)
    assert exc.value.code == "CHECKPOINT_MISMATCH"
    assert refill(env)["fill_gaps"] is None


def test_another_build_of_the_reader_fills_the_gaps(env, monkeypatch):
    with_gaps(env)
    ve.run(args(env, "clean"))
    first = runtime.build_id()
    monkeypatch.setattr(runtime, "build_id", lambda: "c" * 64)
    assert refill(env)["fill_gaps"] is None
    manifest, joined = records(env.tmp / "export")
    assert joined == records(env.tmp / "clean")[1]
    assert manifest["identity"]["reader"]["build_sha256"] == first and manifest["runs"][-1]["reader"]["build_sha256"] == "c" * 64


def without_memory(monkeypatch, *numbers):
    """These functions run out of memory in the fake script."""
    real, items = ve.canonical, {f"function:{number:08x}" for number in numbers}

    def canonical(value):
        if isinstance(value, dict) and value.get("id") in items and "format" in value and "status" in value:
            value = {**{key: value[key] for key in ("format", "kind", "id", "name")}, "status": "error", "stage": "decompile",
                     "error": {"type": gaps.MEMORY, "message": None}}
        return real(value)

    monkeypatch.setattr(ve, "canonical", canonical)


@pytest.mark.parametrize("before", [{"slow": (1,), "undecompiled": ()}, {"slow": (), "undecompiled": (1,)}])
def test_a_retry_that_runs_out_of_memory_offers_more_of_it(env, monkeypatch, before):
    with_gaps(env, **before)
    with monkeypatch.context() as patch:
        without_memory(patch, 1)
        result = refill(env, heap_mb=2048)
    assert result["fill_gaps"][-4:] == ["--function-timeout", "10m", "--heap-mb", "4096"]
    assert "Out of memory: 1" in ve.summary(result)
    assert refill(env)["fill_gaps"] is None


def test_the_command_ends_at_the_longest_limit_and_keeps_a_chosen_heap(env):
    assert with_gaps(env, slow=(1,), undecompiled=())["fill_gaps"][-2] == "--function-timeout"
    env.script.slow = {1}
    result = ve.run(args(env, file=None, fill_gaps=True, function_seconds=86400.0))
    assert result["fill_gaps"] is None and "Another try would not help" in ve.summary(result)
    env.script.slow = {1}
    assert ve.run(args(env, "large", heap_mb=100_000))["fill_gaps"][-2:] == ["--heap-mb", "100000"]


@pytest.mark.parametrize("slow, undecompiled, limit", [((), (1, 2, 4), 600.0), ((1, 2, 4), (), 86400.0)])
def test_the_command_is_there_as_long_as_an_item_had_no_second_try(env, slow, undecompiled, limit):
    with_gaps(env, slow=slow, undecompiled=undecompiled)
    env.script.slow, env.script.stop_at = set(slow), ("function", 2)
    result = ve.run(args(env, file=None, fill_gaps=True, function_seconds=limit))
    assert len(env.script.asked) == 3 and result["fill_gaps"]


def test_only_the_limit_that_an_item_had_counts(env):
    env.script.crash_after, env.script.slow = 9, {1}
    with pytest.raises(ve.ExportError):
        ve.run(args(env, function_seconds=86400.0))
    assert ve.run(args(env, resume=True))["fill_gaps"][-1] == "10m"


def test_a_resume_that_only_checks_keeps_the_options_of_the_run_that_wrote_the_records(env, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(ve, "_finish", lambda *_, **__: (_ for _ in ()).throw(ve.ExportError("STOPPED", "")))
        with pytest.raises(ve.ExportError):
            ve.run(args(env))
    ve.run(args(env, resume=True, function_seconds=3600.0))
    assert records(env.tmp / "export")[0]["options"]["function_seconds"] == 120


def test_the_progress_of_a_fill_has_two_parts(env, monkeypatch, capfd):
    monkeypatch.setattr(ve, "SCREEN", None)
    with_gaps(env)
    capfd.readouterr()
    refill(env)
    steps = [json.loads(line)["data"]["progress"] for line in capfd.readouterr().err.splitlines() if line.startswith("{")]
    assert {(step["part"], step["parts"]) for step in steps if step} == {(1, 2), (2, 2)}


def test_retry_slow_fills_the_export_in_the_same_run(env, monkeypatch, capfd):
    monkeypatch.setattr(ve, "SCREEN", None)
    ve.run(args(env, "clean"))
    env.script.needs, launches, analyses = {1: 600, 4: 130}, env.script.launches, env.script.analyses
    capfd.readouterr()
    result = ve.run(args(env, retry_slow=True, stall_function="main"))
    root = env.tmp / "export"
    beats = [json.loads(line)["data"] for line in capfd.readouterr().err.splitlines() if line.startswith("{")]
    manifest, joined = records(root)
    assert joined == records(env.tmp / "clean")[1] and env.script.asked == {("function", f"function:{n:08x}") for n in (1, 4)}
    assert (env.script.launches, env.script.analyses) == (launches + 4, analyses + 1)
    assert manifest["runs"][-1]["gaps"] == {"items": 2, "filled": 2, "timed_out": 0, "out_of_memory": 0, "limit_seconds": 600, "retry": True}
    assert manifest["runs"][-1]["options"]["stall_function"] is None and result["timeouts"] == 0
    assert result["retry_error"] is None and result["fill_gaps"] is None
    assert not [name for name in ("gaps", "gaps-done", "project") if (root / name).exists()]
    assert "Exported again: 2. Better now: 2." in ve.summary(result)
    # A program that waits for the end must not take the end of the first part for it.
    assert [one["phase"] for one in beats].count("finished") == 1 and beats[-1]["phase"] == "finished"
    parts = [(one["progress"]["part"], one["progress"]["parts"]) for one in beats if one["progress"]]
    assert list(dict.fromkeys(parts)) == [(1, 3), (2, 3), (3, 3), (4, 5), (5, 5)]
    # Each end has its check, and only the last one's stays.
    assert list(dict.fromkeys(one["progress"]["part"] for one in beats if one["progress"] and one["progress"]["name"] == "verdict")) == [3, 5]
    assert result["check"]["state"] == "done" and result["check"]["functions"]["timed_out"] == 0
    assert json.loads((root / "check.json").read_bytes()) == export_check.check(root)


@pytest.mark.parametrize("fills", [False, True])
def test_the_check_after_the_retry_replaces_the_one_before_it(env, monkeypatch, fills):
    env.script.needs, real, told = {1: 600, 4: 2500}, ve._verdict, []
    if fills:
        ve.run(args(env, function_seconds=1.0))
    monkeypatch.setattr(ve, "_verdict", lambda *place: told.append(real(*place)) or told[-1])
    # Function 4 needs more time than the other try gives it.
    result = ve.run(args(env, retry_slow=True, **({"file": None, "fill_gaps": True} if fills else {})))
    assert [one["functions"]["timed_out"] for one in told] == [2, 1] and result["check"] is told[1] and result["timeouts"] == 1
    root = env.tmp / "export"
    assert json.loads((root / "check.json").read_bytes()) == export_check.check(root) and (root / "project").is_dir()
    assert result["check"]["headline"] in ve.summary(result) and told[0]["headline"] != told[1]["headline"]
    # A check that fails after the retry must not leave the first answer there.
    env.script.check = lambda child: child.answer() if env.script.checks % 2 else -9
    env.script.checks = 0
    result = ve.run(args(env, "second", retry_slow=True))
    assert result["check"]["state"] == "failed" and result["retry_error"] is None and not (env.tmp / "second/check.json").exists()
    assert "Nobody knows yet" in ve.summary(result)


@pytest.mark.parametrize("fills", [False, True])
def test_a_stop_during_the_check_ends_the_run_before_the_retry(env, fills):
    env.script.needs, before, real = {1: 600}, signal.getsignal(signal.SIGINT), env.script.check
    if fills:
        ve.run(args(env, function_seconds=1.0))
        signal.signal(signal.SIGINT, before)  # The next run is a new process.

    def stopped(child):
        if not env.script.killed:
            signal.raise_signal(signal.SIGINT)
        return -9

    env.script.check, exports = stopped, env.script.exports
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, retry_slow=True, **({"file": None, "fill_gaps": True} if fills else {})))
    root = env.tmp / "export"
    assert exc.value.code == "STOPPED" and exc.value.message.startswith(gaps.WHOLE_EXPORT) and env.script.killed == 1
    assert f"run export-verbose --output {root} --fill-gaps --function-timeout 10m" in exc.value.message
    assert "Nobody knows yet" in exc.value.message and not (root / "check.json").exists()
    assert beat(root)["phase"] == "stopped" and signal.getsignal(signal.SIGINT) is before and env.script.exports == exports + 1
    env.script.check = real
    result = refill(env)
    assert result["timeouts"] == 0 and result["check"]["state"] == "done"


def test_a_stop_just_before_the_check_skips_it_and_one_when_the_time_is_over_is_not_lost(env, monkeypatch):
    env.script.needs, real = {1: 600}, ve.finalize

    def finalize(*place, **options):
        result = real(*place, **options)
        signal.raise_signal(signal.SIGTERM)
        return result

    monkeypatch.setattr(ve, "finalize", finalize)
    with pytest.raises(ve.ExportError, match=gaps.WHOLE_EXPORT) as exc:
        ve.run(args(env, retry_slow=True))
    assert exc.value.code == "STOPPED" and env.script.killed == 1 and not (env.tmp / "export/check.json").exists()
    monkeypatch.setattr(ve, "finalize", real)
    launch = ve.launch_export

    def late(*place, watch, **options):
        ended = launch(*place, watch=watch, **options)
        watch.exported = 3600.5
        return ended

    def stopped(_):
        signal.raise_signal(signal.SIGINT)
        return -9

    monkeypatch.setattr(ve, "launch_export", late)
    env.script.check = stopped
    with pytest.raises(ve.ExportError, match=gaps.WHOLE_EXPORT) as exc:
        ve.run(args(env, "late", retry_slow=True, total_seconds=3600))
    assert exc.value.code == "STOPPED" and beat(env.tmp / "late")["phase"] == "stopped"


def test_the_check_stays_when_the_retry_can_not_begin_to_change_the_export(env, monkeypatch):
    env.script.needs, real = {1: 600}, os.replace

    def full(old, new):
        if Path(new) == env.tmp / "export/gaps/manifest.json":
            raise OSError(5, "disk")
        real(old, new)

    monkeypatch.setattr(gaps.os, "replace", full)
    result = ve.run(args(env, retry_slow=True))
    root = env.tmp / "export"
    assert result["retry_error"]["code"] == "EXPORT_FAILED" and result["check"]["report"] == "check.json"
    assert json.loads((root / "check.json").read_bytes()) == export_check.check(root)


def test_no_old_check_stays_without_the_manifest(env, monkeypatch):
    env.script.needs, real = {1: 600}, os.replace

    def stop(old, new):
        real(old, new)
        if Path(new) == env.tmp / "export/gaps/manifest.json":
            signal.raise_signal(signal.SIGINT)

    monkeypatch.setattr(gaps.os, "replace", stop)
    with pytest.raises(ve.ExportError, match="while it put the new records in place") as exc:
        ve.run(args(env, retry_slow=True))
    root = env.tmp / "export"
    assert exc.value.code == "STOPPED" and not (root / "manifest.json").exists() and not (root / "check.json").exists()
    monkeypatch.setattr(gaps.os, "replace", real)
    assert refill(env)["timeouts"] == 0 and json.loads((root / "check.json").read_bytes()) == export_check.check(root)


def test_a_stop_during_the_check_after_the_retry_only_skips_that_check(env):
    env.script.needs = {1: 600}

    def second(child):
        if env.script.checks == 1:
            return child.answer()
        signal.raise_signal(signal.SIGINT)
        return -9

    env.script.check = second
    result = ve.run(args(env, retry_slow=True))
    assert result["check"]["state"] == "stopped" and result["retry_error"] is None and result["timeouts"] == 0
    assert beat(env.tmp / "export")["phase"] == "finished"


def test_retry_slow_tries_only_what_ran_out_of_time_and_only_once(env):
    env.script.needs, env.script.undecompiled = {1: 1000, 4: 600}, {2}
    result = ve.run(args(env, retry_slow=True))
    root = env.tmp / "export"
    manifest = records(root)[0]
    assert env.script.asked == {("function", f"function:{n:08x}") for n in (1, 4)} and env.script.exports == 2
    assert [item["limit_seconds"] for item in manifest["timeouts"]] == [600]
    # The next step is still the one for a person, with more time.
    assert result["fill_gaps"][-1] == "50m" and (root / "project").is_dir() and result["retry_error"] is None
    assert "Exported again: 2. Better now: 1. Out of time: 1." in ve.summary(result)
    assert ve.load_checkpoint(root)["state"] == "complete"


def test_retry_slow_does_nothing_without_a_slow_item(env):
    env.script.undecompiled = {2}
    result = ve.run(args(env, retry_slow=True))
    assert env.script.exports == 1 and result["retry_error"] is None and beat(env.tmp / "export")["phase"] == "finished"
    env.script.needs = {1: 90000}
    result = ve.run(args(env, "longest", retry_slow=True, function_seconds=86400.0))
    assert env.script.exports == 2 and result["timeouts"] == 1 and beat(env.tmp / "longest")["phase"] == "finished"


def test_a_retry_that_fails_leaves_a_finished_export_that_says_so(env):
    env.script.needs, env.script.dies = {1: 600}, 2
    result = ve.run(args(env, retry_slow=True))
    root = env.tmp / "export"
    assert result["state"] == "complete" and result["timeouts"] == 1 and result["fill_gaps"][-1] == "10m"
    assert result["retry_error"]["code"] == "EXPORT_FAILED"
    assert f"then run export-verbose --output {root} --fill-gaps --function-timeout 10m" in result["retry_error"]["message"]
    assert "--retry-slow did not end: Ghidra did not finish" in ve.summary(result)
    assert result["check"]["functions"]["timed_out"] == 1 and env.script.checks == 1
    assert json.loads((root / "check.json").read_bytes()) == export_check.check(root)
    env.script.dies = env.script.exports + 2
    without = ve.run(args(env, "without", retry_slow=True, no_sqlite=True))
    assert "--fill-gaps --function-timeout 10m --no-sqlite" in without["retry_error"]["message"]
    assert beat(root)["phase"] == "finished" and len(records(root)[0]["runs"]) == 1
    assert refill(env)["fill_gaps"] is None


def test_a_stop_during_the_retry_keeps_the_export(env):
    ve.run(args(env, "clean"))
    env.script.needs, env.script.stops = {1: 600}, env.script.exports + 2
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, retry_slow=True))
    root = env.tmp / "export"
    assert exc.value.code == "STOPPED" and beat(root)["phase"] == "stopped" and records(root)[0]["timeouts"]
    # What the check said of the export before the retry is still right.
    assert json.loads((root / "check.json").read_bytes())["headline"] in exc.value.message
    assert "the export is complete" in exc.value.message and "--fill-gaps --function-timeout 10m" in exc.value.message
    assert "resume" not in exc.value.message
    refill(env)
    assert records(root)[1] == records(env.tmp / "clean")[1]


def test_a_retry_that_fails_at_its_last_step_is_finished_by_the_next_run(env, monkeypatch):
    env.script.needs, real, calls = {1: 600}, ve.finalize, []

    def finalize(*place, **options):
        calls.append(1)
        if len(calls) == 2:
            raise ve.ExportError("EXPORT_FAILED", "a helper was killed; rerun with --resume")
        return real(*place, **options)

    monkeypatch.setattr(ve, "finalize", finalize)
    with pytest.raises(ve.ExportError, match="--fill-gaps --function-timeout 10m") as exc:
        ve.run(args(env, retry_slow=True))
    assert exc.value.code == "EXPORT_FAILED" and beat(env.tmp / "export")["phase"] == "failed"
    exports = env.script.exports
    assert refill(env)["timeouts"] == 0 and env.script.exports == exports


def test_the_timeout_of_a_run_holds_for_its_retry_too(env, monkeypatch):
    env.script.needs, real, used, limits = {1: 600}, ve.launch_export, [100.0], []

    def launch(given, *, watch, **more):
        limits.append(given.total_seconds)
        ended = real(given, watch=watch, **more)
        watch.exported = used[0]
        return ended

    monkeypatch.setattr(ve, "launch_export", launch)
    assert ve.run(args(env, retry_slow=True, total_seconds=3600))["timeouts"] == 0 and limits == [3600, 3500]
    used[0] = 3600.5
    result = ve.run(args(env, "late", retry_slow=True, total_seconds=3600))
    assert result["timeouts"] == 1 and result["retry_error"]["code"] == "TIME_LIMIT" and len(limits) == 3
    assert "--timeout (1 hour) was over" in ve.summary(result) and beat(env.tmp / "late")["phase"] == "finished"


def test_a_retry_that_the_timeout_ends_says_how_far_it_came(env, monkeypatch):
    env.script.needs, real, launches = {1: 600, 4: 600}, ve.launch_export, []

    def launch(given, **more):
        launches.append(1)
        if len(launches) == 2:
            env.script.stop_at = ("function", 4)
        return real(given, **more)

    monkeypatch.setattr(ve, "launch_export", launch)
    result = ve.run(args(env, retry_slow=True, total_seconds=3600))
    assert result["timeouts"] == 1 and result["fill_gaps"] and records(env.tmp / "export")[0]["runs"][-1]["gaps"]["items"] == 1
    assert result["retry_error"] == {"code": "TIME_LIMIT", "message": "--timeout (1 hour) was over after 1 of 2 items"}
    # Whoever reads only the last heartbeat learns it too.
    last = json.loads((env.tmp / "export/heartbeat.json").read_bytes())
    assert last["gaps"] == job_answers.done("export-verbose", result)["gaps"] and last["gaps"][-1]["code"] == "RETRY_NOT_DONE"


@pytest.mark.parametrize("fills", [False, True])
@pytest.mark.parametrize("when", ["finalize", "slow"])
def test_a_stop_between_the_end_and_the_retry_is_not_lost(env, monkeypatch, fills, when):
    env.script.needs = {1: 600}
    if fills:
        ve.run(args(env, function_seconds=1.0))
    module, real, before = ve if when == "finalize" else gaps, getattr(ve if when == "finalize" else gaps, when), signal.getsignal(signal.SIGINT)
    exports, calls = env.script.exports, []

    def stop(*place, **options):
        result = real(*place, **options)
        calls.append(1)
        # The second look at the slow items comes after _finish, where Ghidra's handlers are gone.
        if len(calls) == (1 if when == "finalize" else 2):
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(0.05)
        return result

    monkeypatch.setattr(module, when, stop)
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, retry_slow=True, **({"file": None, "fill_gaps": True} if fills else {})))
    root = env.tmp / "export"
    assert exc.value.code == "STOPPED" and exc.value.message.startswith(gaps.WHOLE_EXPORT) and env.script.exports == exports + 1
    assert beat(root)["phase"] == "stopped" and signal.getsignal(signal.SIGINT) is before
    assert f"run export-verbose --output {root} --fill-gaps --function-timeout 10m" in exc.value.message
    monkeypatch.undo()


@pytest.mark.parametrize("fault", [MemoryError(), RuntimeError("bug"), OSError(5, "disk")])
def test_no_fault_of_the_retry_fails_a_complete_export(env, monkeypatch, fault):
    env.script.needs = {1: 600}

    def broken(*_, **__):
        raise fault

    monkeypatch.setattr(gaps, "_new_records", broken)
    result = ve.run(args(env, retry_slow=True, heap_mb=100000))
    assert result["state"] == "complete" and result["retry_error"]["code"] == "EXPORT_FAILED"
    assert " ".join(result["fill_gaps"]) in result["retry_error"]["message"] and "--heap-mb 100000" in result["retry_error"]["message"]
    assert beat(env.tmp / "export")["phase"] == "finished"


def test_the_next_command_knows_the_fill_and_its_retry(env, monkeypatch):
    with_gaps(env, slow=(1,), undecompiled=(2,))
    env.script.needs, env.script.undecompiled = {1: 1000}, {2}
    # Function 2 failed again although it had enough of everything, and function 1 is there now.
    assert refill(env, retry_slow=True)["fill_gaps"] is None
    shutil.rmtree(env.tmp / "export")
    env.script.needs, env.script.undecompiled = {}, set()
    with_gaps(env, slow=(1,), undecompiled=(2,))
    env.script.needs = {1: 1000}
    without_memory(monkeypatch, 2)
    assert "--heap-mb" in refill(env, retry_slow=True)["fill_gaps"]


def test_a_resumed_export_and_a_fill_can_retry_too(env):
    env.script.needs, env.script.crash_after = {1: 600, 4: 2500}, 3
    with pytest.raises(ve.ExportError):
        ve.run(args(env, retry_slow=True))
    assert ve.run(args(env, resume=True, retry_slow=True))["timeouts"] == 1
    # The first try of the fill has 10 minutes and the other one 50.
    result = ve.run(args(env, file=None, fill_gaps=True, retry_slow=True, function_seconds=150.0))
    assert result["timeouts"] == 0 and len(records(env.tmp / "export")[0]["runs"]) == 5


def test_the_limit_of_a_stopped_run_counts(env):
    with_gaps(env, undecompiled=())
    env.script.slow, env.script.crash_after = {1, 4}, 2
    with pytest.raises(ve.ExportError):
        ve.run(args(env, file=None, fill_gaps=True, function_seconds=3600.0))
    result = refill(env)
    # Function 1 had an hour before the stop. Ten minutes would tell nothing new.
    assert env.script.asked == {("function", "function:00000004")} and result["fill_gaps"][-1] == "5h"


def test_a_change_that_ran_out_of_memory_at_its_end_goes_on_with_fewer_cores(env, monkeypatch):
    with_gaps(env)
    real, widths = ve.finalize, []

    def finalize(*place, **options):
        widths.append(options["cores"])
        if len(widths) == 1:
            raise ve.ExportError("EXPORT_FAILED", "a helper was killed")
        return real(*place, **options)

    monkeypatch.setattr(ve, "finalize", finalize)
    with pytest.raises(ve.ExportError):
        refill(env, cores="2")
    refill(env, cores="1")
    assert widths[-1] == 1


@pytest.mark.parametrize("step", ["_checked", "_make_parts"])
def test_a_stop_between_the_steps_says_so(env, monkeypatch, step):
    with_gaps(env)
    before = kept(env.tmp / "export")

    def stop(*_):
        os.kill(os.getpid(), signal.SIGINT)
        time.sleep(1)

    with monkeypatch.context() as patch:
        patch.setattr(gaps, step, stop)
        with pytest.raises(ve.ExportError) as exc:
            refill(env)
    assert exc.value.code == "STOPPED" and kept(env.tmp / "export") == before
    shutil.rmtree(env.tmp / "export/logs")
    assert refill(env)["fill_gaps"] is None


@pytest.mark.parametrize("step", ["_export", "_make_parts"])
def test_a_second_stop_right_after_the_first_changes_nothing(env, monkeypatch, step):
    with_gaps(env)
    real, before = ve.Watch.beat, signal.getsignal(signal.SIGINT)

    def beat(watch, phase, **more):
        if phase == "stopped":
            os.kill(os.getpid(), signal.SIGINT)
            time.sleep(0.1)
        return real(watch, phase, **more)

    def stop(*_):
        # Ghidra's launch has a handler of its own, which ends in this error.
        raise ve.ExportError("STOPPED", "stopped by a signal; rerun with --resume to continue")

    monkeypatch.setattr(ve.Watch, "beat", beat)
    monkeypatch.setattr(gaps, step, stop)
    with pytest.raises(ve.ExportError) as exc:
        refill(env)
    assert exc.value.code == "STOPPED" and signal.getsignal(signal.SIGINT) is before


@pytest.mark.parametrize("name", ["logs/analyzeHeadless.log", "checkpoint.json.tmp"])
def test_a_file_with_a_second_name_outside_is_not_written(env, name):
    with_gaps(env)
    outside, inside = env.tmp / "outside", env.tmp / "export" / name
    outside.write_text("mine")
    inside.unlink(missing_ok=True)
    os.link(outside, inside)
    with pytest.raises(ve.ExportError):
        refill(env)
    assert outside.read_text() == "mine"


@pytest.mark.parametrize("place", ["gaps", "gaps/new", "gaps/run-00001", "gaps-done", "records", "logs", "derived", "project/x",
                                   "logs/analyzeHeadless.log", "checkpoint.json.tmp", "heartbeat.json.tmp", "manifest.json.tmp",
                                   "derived/global_access-00001.jsonl.tmp"])
def test_a_link_in_the_export_is_refused_and_nothing_outside_changes(env, place):
    with_gaps(env)
    root, outside = env.tmp / "export", env.tmp / "outside"
    (outside / "records").mkdir(parents=True)
    for name in ("ready.json", "manifest.json", "records/function-00001.jsonl", "function-00001.jsonl"):
        (outside / name).write_text("mine")
    link = root / place
    if link.is_dir():
        shutil.rmtree(link)
    link.unlink(missing_ok=True)
    link.parent.mkdir(exist_ok=True)
    link.symlink_to(outside if "." not in link.name else outside / "manifest.json")
    before, inside = snapshot(outside), kept(root)
    with pytest.raises(ve.ExportError) as exc:
        refill(env)
    assert exc.value.code == "INVALID_CHECKPOINT" and snapshot(outside) == before and kept(root) == inside


def test_a_function_without_c_that_runs_out_of_time_gets_more_of_it(env):
    assert with_gaps(env, slow=())["fill_gaps"][-1] == "2m"
    env.script.slow = {2}
    result = refill(env)
    assert result["decompile_errors"] == 1 and result["fill_gaps"][-1] == "50m"
    assert "Out of time: 1" in ve.summary(result)


def test_no_command_is_offered_where_another_try_ends_the_same_way(env):
    with_gaps(env, slow=())
    env.script.undecompiled = {2}
    result = refill(env)
    assert result["decompile_errors"] == 1 and result["fill_gaps"] is None and "Another try would not help" in ve.summary(result)


def test_a_shorter_limit_does_not_replace_a_longer_one(env):
    with_gaps(env, slow=(1,), undecompiled=())
    env.script.slow = {1}
    assert refill(env)["fill_gaps"][-1] == "50m"
    assert ve.run(args(env, file=None, fill_gaps=True, function_seconds=5.0))["fill_gaps"][-1] == "50m"
    rows = [json.loads(line) for line in records(env.tmp / "export")[1]["function"].splitlines()]
    assert rows[1]["limit_seconds"] == 600


def test_a_run_that_reaches_its_time_limit_puts_in_what_is_done(env):
    with_gaps(env)
    env.script.stop_at = ("function", 1)
    result = refill(env)
    manifest, _ = records(env.tmp / "export")
    assert manifest["runs"][-1]["gaps"]["items"] < 3 and result["fill_gaps"]
    assert refill(env)["fill_gaps"] is None


def test_a_full_disk_names_the_right_command(env, monkeypatch):
    with_gaps(env)
    before = kept(env.tmp / "export")

    def full(*_):
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr(gaps, "_make_parts", full)
    with pytest.raises(ve.ExportError) as exc:
        refill(env)
    assert "disk is full" in exc.value.message and "resume" not in exc.value.message
    assert kept(env.tmp / "export") == before


@pytest.mark.parametrize("change, code", [
    ("ghidra", "CHECKPOINT_MISMATCH"), ("project", "INVALID_CHECKPOINT"), ("part", "INVALID_CHECKPOINT"),
    ("analysis", "CHECKPOINT_MISMATCH"), ("file", "INVALID_ARGUMENTS"), ("manifest", "INVALID_CHECKPOINT")])
def test_a_refused_refill_changes_no_record(env, monkeypatch, change, code):
    with_gaps(env)
    root, more = env.tmp / "export", {}
    if change == "ghidra":
        monkeypatch.setattr(ve, "_ghidra_version", lambda: "13.0")
    elif change == "project":
        shutil.rmtree(root / "project")
    elif change == "part":
        path = root / "records/string-00001.jsonl"
        path.write_bytes(path.read_bytes().replace(b"hello", b"jello", 1))
    elif change == "analysis":
        env.script.fingerprint_salt = "another"
    elif change == "file":
        more = {"file": env.binary}
    else:
        (root / "manifest.json").unlink()
        (root / "export.sqlite").unlink()       # With it, the manifest would come back.
    before = {name: data for name, data in snapshot(root).items() if name.startswith(("records", "manifest", "checkpoint", "derived"))}
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, **{"file": None, "fill_gaps": True, **more}))
    assert exc.value.code == code
    assert before == {name: data for name, data in snapshot(root).items() if name in before}


def test_a_server_program_is_filled_without_the_server(server):
    server.script.slow = {3}
    ve.run(saved(server))
    server.script.slow = set()
    copies = len(server.script.copies)
    ve.run(args(server, file=None, fill_gaps=True))
    manifest, _ = records(server.tmp / "export")
    assert manifest["timeouts"] == [] and manifest["source"]["revision"] and len(server.script.copies) == copies


def test_the_printed_command_names_the_folder_of_the_host():
    words = ["export-verbose", "--output", "/artifacts/a b", "--fill-gaps"]
    mounts = [gaps.replay_command.Mount("/artifacts", "8:1", "/home/me/out"),
              gaps.replay_command.Mount("/etc/hostname", "8:1", "/var/lib/docker/containers/x/hostname")]
    text, note = gaps.command(Path("/artifacts/a b"), words, mounts)
    assert "-v /home/me/out:/artifacts " in "\n".join(text) and "--output '/artifacts/a b' --fill-gaps" in text[-1]
    assert "Replace" not in note
    text, note = gaps.command(Path("/artifacts/a b"), words, mounts[:1])
    assert "-v YOUR_FOLDER:/artifacts " in "\n".join(text) and "mounted at /artifacts" in note
    assert gaps.command(Path("/somewhere/a"), words, mounts)[0] == ["export-verbose --output '/artifacts/a b' --fill-gaps"]


def test_more_memory_is_offered_for_a_function_that_ran_out_of_it(tmp_path):
    project = tmp_path / "project"
    (project / "spt-verbose.rep").mkdir(parents=True)
    (project / "spt-verbose.gpr").touch()
    manifest = {"timeouts": [], "decompile_errors": [], "options": {"function_seconds": 90.0, "heap_mb": 3000},
                "runs": [{"options": {"function_seconds": 90.0}}],
                "errors": [{"kind": "function", "id": "function:1", "type": "java.lang.OutOfMemoryError"}]}
    assert gaps.arguments(tmp_path, manifest)[-4:] == ["--function-timeout", "1m30s", "--heap-mb", "6000"]


# ---- C that can't be trusted -----------------------------------------------------------------------


def test_a_blank_function_is_no_success(env):
    env.script.blank = {3}
    result = ve.run(args(env))
    root = env.tmp / "export"
    manifest, _ = records(root)
    assert manifest["untrusted_c"] == [{"id": "function:00000003", "name": "function_3", "grade": "unusable",
                                        "reasons": ["blank"], "lost": 0.0}]
    assert (result["unusable_c"], result["partial_c"], result["decompile_errors"]) == (1, 0, 0)
    # Nothing else failed. Even so, the analysis stays, because somebody has to look at the function in Ghidra.
    assert (root / "project").is_dir() and result["fill_gaps"] is None
    text = ve.summary(result)
    assert "can't be used: 1" in text and "function_3: the C is blank" in text and "No other try is known to help" in text
    # If the check found it too, its names stand there, and no second number that can differ.
    grades = {"unusable": 1, "partial": 4}
    result["check"] |= {"functions": grades, "worst": [{"name": "function_3", "grade": "unusable", "reasons": ["blank"], "lost": 1.0}]}
    assert "can't be used" not in ve.summary(result) and "function_3: the C is blank" in ve.summary(result)
    env.script.blank = set()
    clean = ve.run(args(env, "clean"))
    assert clean["unusable_c"] == 0 and "can't be used" not in ve.summary(clean) and not (env.tmp / "clean/project").exists()


def test_blank_functions_are_counted_while_the_export_runs(env):
    env.script.blank = {1, 3}
    ve.run(args(env))
    watch = ve.Watch(env.tmp / "export")
    (env.tmp / "export/.progress.json").write_text(json.dumps({
        "kind": "function", "done": {"function": 7}, "totals": {"function": 9}, "current": None, "slow": []}))
    with (env.tmp / "export/records/function-00001.jsonl").open("ab") as stream:
        stream.write(b'{"half')
    for _ in range(2):
        beat = watch.beat("export")
        assert beat["progress"]["untrusted_c"] == {"unusable": 2, "partial": 0}
        assert beat["step"]["text"] == "decompiling the functions: 7 of 9 done (77%), 2 without usable C"


def test_the_result_of_an_export_says_what_the_check_finds(env, capfd):
    """An export that worked can still lack most of the program. Whoever reads only the result must see that."""
    env.script.slow = {3}
    result = ve.run(args(env))
    report = export_check.check(env.tmp / "export")
    told = result["check"]
    assert (told["state"], told["report"], env.script.checks) == ("done", "check.json", 1)
    assert json.loads((env.tmp / "export/check.json").read_bytes()) == report
    assert (told["verdict"], told["headline"], told["findings"]) == (report["verdict"], report["headline"], report["findings"])
    assert told["verdict"] != "nothing_found" and told["percent_of_code"] == report["code"]["by_grade"]["good"]["percent_of_code"]
    assert told["functions"] == {grade: count["functions"] for grade, count in report["code"]["by_grade"].items()} and sum(told["functions"].values()) == report["code"]["functions"]
    page = ve.summary(result)
    assert report["headline"] in page and "check.json has the whole answer" in page
    assert all(item["text"] in page for item in report["findings"] if item["level"] == "gaps")
    assert beat(env.tmp / "export")["phase"] == "finished"
    # What was filled is checked again, and the old answer never stays beside new records.
    env.script.slow = set()
    refill(env)
    assert env.script.checks == 2 and json.loads((env.tmp / "export/check.json").read_bytes()) == export_check.check(env.tmp / "export")


def test_an_export_is_never_lost_for_its_check_and_says_that_it_has_none(env):
    def killed(child):  # As when there is not enough memory.
        child.stdout.write(b'{"status": "ok", "res')
        child.stdout.flush()
        return -9

    def slow(child):
        if not env.script.killed:
            signal.raise_signal(signal.SIGINT)
            raise ve.subprocess.TimeoutExpired("check", 1)
        return -9

    before = signal.getsignal(signal.SIGINT)
    for name, check, state in (("a", killed, "failed"), ("b", slow, "stopped")):
        env.script.check = check
        result = ve.run(args(env, name=name))
        # Ctrl+C after the last heartbeat, for example while the scratch folder goes away, must not hide this result.
        assert result["state"] == "complete" and signal.getsignal(signal.SIGINT) is signal.SIG_IGN
        signal.signal(signal.SIGINT, before)
        told = result["check"]
        assert (told["state"], told["verdict"], told["report"], told["percent_of_code"]) == (state, None, None, None)
        assert "Nobody knows yet" in ve.summary(result) and "Run check-export" in told["headline"]
        # What is there can be looked at, and nothing is told to have failed again.
        assert (env.tmp / name / ve.PROJECT).exists() and "in case the check finds" in ve.why_kept(result)
        assert "Another try would not help" not in ve.summary(result)
        assert not list((env.tmp / name).glob("*check.json")) and records(env.tmp / name)[0]["state"] == "complete"
        assert beat(env.tmp / name)["phase"] == "finished"


def test_an_export_that_was_killed_in_its_check_says_so_when_it_is_started_again(env):
    def dead(child):
        raise Killed  # As SIGKILL, this passes everything that handles a failure.

    env.script.check = dead
    with pytest.raises(Killed):
        ve.run(args(env))
    root = env.tmp / "export"
    assert (root / "manifest.json").exists() and not (root / "check.json").exists()
    for how in ({"resume": True}, {"fill_gaps": True, "file": None}):
        with pytest.raises(ve.ExportError) as exc:
            ve.run(args(env, **how))
        assert exc.value.code == "ALREADY_COMPLETE" and "Nobody knows yet" in exc.value.message and "check-export" in exc.value.message
    (root / "check.json").write_text(json.dumps({"headline": "This export has gaps."}))
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, resume=True))
    assert exc.value.message.endswith("exports them again. This export has gaps.")
    # Whatever wrote that file, it neither reaches the terminal as it is nor hides that the export is complete.
    for text in (json.dumps({"headline": "\x1b[31mred\x07" + "x" * 5000}), "[" * 200000):
        (root / "check.json").write_text(text)
        with pytest.raises(ve.ExportError) as exc:
            ve.run(args(env, resume=True))
        assert exc.value.code == "ALREADY_COMPLETE" and "\x1b" not in exc.value.message and len(exc.value.message) < 1000


def test_the_result_names_the_functions_that_nothing_else_tells(env):
    """Functions that ran out of time are in the manifest. They must not push the others out of the few names."""
    report = export_check.check((ve.run(args(env)), env.tmp / "export")[1])
    late = [{"name": f"late{n}", "grade": "timed_out"} for n in range(5)]
    report["code"]["largest_with_problems"] = [*late, {"name": "cut", "grade": "unusable"}]
    told = ve._told(report)
    assert [item["name"] for item in told["worst"]] == ["cut"] and told["report"] is None


def test_an_answer_of_the_check_that_nobody_expects_does_not_end_the_export(env, monkeypatch):
    for number, answer in enumerate((b"[1]", b'{"code": 5}', b"{}", b"null", b"[" * 200000)):
        def wait(child, answer=answer):
            child.stdout.write(answer)
            child.stdout.flush()
            return 0

        env.script.check = wait
        result = ve.run(args(env, name=f"e{number}"))
        assert (result["state"], result["check"]["state"]) == ("complete", "failed"), answer[:30]
        assert not list((env.tmp / f"e{number}").glob("*check.json*"))
    # No room for the report: the text must not name a file that is not there.
    env.script.check = lambda child: child.answer()
    real = os.replace

    def full(old, new):
        if Path(new).name == "check.json":
            raise OSError(28, "No space left on device")
        real(old, new)

    monkeypatch.setattr(ve.os, "replace", full)
    result = ve.run(args(env, name="full"))
    assert result["check"]["state"] == "done" and result["check"]["report"] is None
    assert not list((env.tmp / "full").glob("*.tmp"))
    assert "check.json" not in ve.summary(result) and "check-export shows it" in ve.summary(result)


def test_the_check_of_an_export_is_the_command_check_export(tmp_path, monkeypatch):
    """The real process, on a folder that is no export."""
    (tmp_path / "export").mkdir()
    watch = ve.Watch(tmp_path / "export")
    told = ve._verdict(tmp_path / "export", SimpleNamespace(heartbeat_seconds=30), watch, 0)
    assert told["state"] == "failed"
    seen = []
    run = ve.subprocess.Popen
    monkeypatch.setattr(ve.subprocess, "Popen", lambda command, **more: seen.append((command, more["cwd"])) or run(command, **more))
    ve._verdict(tmp_path / "export", SimpleNamespace(heartbeat_seconds=30), watch, 0)
    (command, folder), = seen
    done = run(command, cwd=folder, stdout=-1, stderr=-1)
    assert done.communicate()[0] == b"" and done.returncode == 1 and command[-1] == "--report"
    done = run(command[:-1], cwd=folder, stdout=-1, stderr=-1)
    answer = answers.check(json.loads(done.communicate()[0]))
    assert done.returncode == 1 and answer["error"]["code"] == "EXPORT_UNKNOWN"


def test_a_failure_of_the_judgement_does_not_end_the_export(env, monkeypatch):
    def fails(_):
        raise RecursionError

    monkeypatch.setattr(ve.trust, "check", fails)
    result = ve.run(args(env))
    assert result["check"]["state"] == "failed"
    assert result["unchecked_c"] and "could not be checked" in ve.summary(result) and records(env.tmp / "export")[0]["untrusted_c"][0]["reasons"] == ["RecursionError"]


TRIED = {"tried": ["no_types"], "way": None}


@pytest.mark.parametrize("what", ["undecompiled", "blank"])
def test_a_try_that_ran_out_of_time_is_a_gap(env, what):
    """The record keeps all it has. More time can bring the C, so the export offers it."""
    setattr(env.script, what, {3})
    env.script.hurried, env.script.tried = {3}, TRIED
    result = ve.run(args(env))
    assert result["timeouts"] == 0 and result["fill_gaps"][-2:] == ["--function-timeout", "10m"]
    root = env.tmp / "export"
    manifest = records(root)[0]
    item, = manifest["decompile_errors"] + manifest["untrusted_c"]
    assert (item["id"], item["limit_seconds"]) == ("function:00000003", 120)
    # Again too little: the next command has five times that, and the run says why.
    result = refill(env)
    assert result["fill_gaps"][-2:] == ["--function-timeout", "50m"]
    assert records(root)[0]["runs"][-1]["gaps"] == {"items": 1, "filled": 0, "timed_out": 1, "out_of_memory": 0, "limit_seconds": 600}
    # Every way was tried now, and none helped. A person has to look, so the analysis stays, but there is no command.
    env.script.hurried = set()
    result = refill(env, function_seconds=3000.0)
    assert result["fill_gaps"] is None and (root / "project").is_dir()
    assert result["decompile_errors"] + result["unusable_c"] == 1
    setattr(env.script, what, set())


def test_the_time_that_was_missing_brings_the_c(env):
    env.script.blank, env.script.hurried, env.script.tried = {3}, {3}, TRIED
    ve.run(args(env))
    env.script.blank, env.script.hurried, env.script.tried = set(), set(), {}
    result = refill(env)
    assert result["unusable_c"] == 0 and result["fill_gaps"] is None and not (env.tmp / "export/project").exists()
    assert records(env.tmp / "export")[0]["runs"][-1]["gaps"]["filled"] == 1


def test_no_command_for_a_function_where_every_way_was_tried(env):
    env.script.undecompiled, env.script.tried = {2}, TRIED
    result = ve.run(args(env))
    assert result["decompile_errors"] == 1 and result["fill_gaps"] is None
    assert "Another try would not help" in ve.summary(result) and (env.tmp / "export/project").is_dir()


@pytest.mark.parametrize("c", ["", " \n\n"])
def test_c_without_a_word_does_not_break_the_export(env, monkeypatch, c):
    plain = record

    def empty(kind, index):
        row = plain(kind, index)
        if kind == "function" and index == 3:
            row["decompiled"]["c"] = c
        return row

    monkeypatch.setitem(globals(), "record", empty)
    result = ve.run(args(env))
    assert result["unusable_c"] == 1 and records(env.tmp / "export")[0]["untrusted_c"][0]["reasons"] == ["no_c"]


def test_a_manifest_from_before_the_check_can_be_filled(env):
    with_gaps(env, slow=(1,), undecompiled=())
    path = env.tmp / "export/manifest.json"
    manifest = json.loads(path.read_bytes())
    del manifest["untrusted_c"]
    path.write_bytes(ve.canonical(manifest) + b"\n")
    assert refill(env)["fill_gaps"] is None


def test_the_most_time_there_is_ends_the_commands(env):
    """A fill that runs out of time leaves the older, better record. That one must say how long was not enough."""
    env.script.undecompiled, env.script.hurried, env.script.tried = {3}, {3}, TRIED
    ve.run(args(env))
    env.script.slow = {3}
    result = refill(env)
    assert result["fill_gaps"][-2:] == ["--function-timeout", "50m"]
    manifest, joined = records(env.tmp / "export")
    assert manifest["timeouts"] == [] and manifest["decompile_errors"][0]["limit_seconds"] == 600
    assert refill(env, function_seconds=86400.0)["fill_gaps"] is None


def test_memory_that_ran_out_during_another_try_gives_a_larger_heap(env):
    env.script.undecompiled, env.script.tried = {3}, {**TRIED, "out_of_memory": True}
    result = ve.run(args(env, heap_mb=4000))
    assert result["fill_gaps"][-2:] == ["--heap-mb", "8000"]
    env.script.undecompiled, env.script.tried = set(), {}
    assert refill(env)["fill_gaps"] is None


def test_c_that_stays_blank_is_not_filled(env):
    env.script.blank, env.script.hurried, env.script.tried = {3}, {3}, TRIED
    ve.run(args(env))
    env.script.hurried = set()
    result = refill(env)
    assert result["unusable_c"] == 1 and records(env.tmp / "export")[0]["runs"][-1]["gaps"]["filled"] == 0


@pytest.mark.parametrize("tmp_free, size, beside", [
    (1 << 40, 100 << 20, False), (512 << 20, 100 << 20, True), (512 << 20, 10 << 20, False), (1 << 20, 10, True),
    (1 << 30, None, True), (4 << 30, None, False)])
def test_temporary_files_go_where_there_is_room(env, monkeypatch, tmp_free, size, beside):
    """A /tmp of 1 GiB was full after minutes with a program of 125 MB."""
    monkeypatch.setattr(ve, "TEMPORARY", env.tmp / "scratch")
    monkeypatch.setattr(ve, "free_space", lambda folder: tmp_free if folder == env.tmp / "scratch" else 1 << 35)
    given = args(env, scratch_dir=None)
    with ve.scratch_folder(given, given.output, size) as root:
        assert root.parent == (env.tmp if beside else env.tmp / "scratch") and root.stat().st_mode & 0o777 == 0o700
        assert given.scratch_dir == root.parent
    assert not root.exists()


@pytest.mark.parametrize("docker, share, free, beside", [
    (True, False, 1 << 35, True), (False, False, 1 << 35, False), (True, True, 1 << 35, False), (True, False, 1 << 20, False)])
def test_temporary_files_stay_out_of_dockers_storage(env, monkeypatch, docker, share, free, beside):
    """A killed container leaves them there, where nobody finds them. A /tmp that somebody mounted is used."""
    monkeypatch.setattr(ve, "TEMPORARY", env.tmp / "scratch")
    monkeypatch.setattr(ve, "in_docker_storage", lambda folder: docker)
    monkeypatch.setattr(ve, "on_share", lambda folder: share)
    monkeypatch.setattr(ve, "free_space", lambda folder: 1 << 35 if folder == env.tmp / "scratch" else free)
    given = args(env, scratch_dir=None)
    with ve.scratch_folder(given, given.output, 10 << 20) as root:
        assert root.parent == (env.tmp if beside else env.tmp / "scratch")


@pytest.mark.parametrize("beside", [True, False])
def test_a_program_that_is_too_large_for_both_disks_gets_the_one_with_more_room(env, monkeypatch, beside):
    monkeypatch.setattr(ve, "TEMPORARY", env.tmp / "scratch")
    monkeypatch.setattr(ve, "in_docker_storage", lambda folder: True)
    monkeypatch.setattr(ve, "free_space", lambda folder: (50 << 30) if (folder == env.tmp / "scratch") == beside else 90 << 30)
    given = args(env, scratch_dir=None)
    with ve.scratch_folder(given, given.output, 4 << 30) as root:
        assert root.parent == (env.tmp if beside else env.tmp / "scratch")


def test_the_folder_of_a_share_is_known_by_its_nearest_mount(monkeypatch):
    mounts = "/dev/sda / xfs rw 0 0\nserver:/home /home nfs4 rw 0 0\n/dev/sdb /home/me/local ext4 rw 0 0\n"
    monkeypatch.setattr(ve.Path, "read_text", lambda path, **_: mounts)
    assert [ve.on_share(Path(name)) for name in ("/home/me", "/home/me/local/x", "/homes", "/")] == [True, False, False, False]


@pytest.mark.parametrize("disk, stays", [("xfs", False), ("nfs4", True), ("something-new", True)])
def test_a_run_deletes_what_killed_runs_of_other_exports_left(env, monkeypatch, disk, stays):
    monkeypatch.setattr(ve, "disk_kind", lambda folder: disk)
    killed, working, older = (env.tmp / f"{ve._beside(Path(name))}abcdefgh" for name in ("killed", "working", "older"))
    for folder in (killed, working, older):
        folder.mkdir()
    # A reader before 2.0 can still be at work in the third. It holds nothing.
    for folder in (killed, working):
        (folder / ve.HELD).touch()
    fd = os.open(working, os.O_RDONLY)
    ve.fcntl.flock(fd, ve.fcntl.LOCK_EX)
    try:
        assert ve.run(args(env, scratch_dir=None))["state"] == "complete"
    finally:
        os.close(fd)
    assert (killed.exists(), working.exists(), older.exists()) == (stays, True, True)


def test_a_scratch_folder_that_was_given_is_used(env, monkeypatch):
    monkeypatch.setattr(ve, "free_space", lambda folder: 0)
    given = args(env)
    with ve.scratch_folder(given, given.output, 1 << 30) as root:
        assert root.parent == env.tmp / "scratch"


@pytest.mark.parametrize("name", ["export", "my app; 'x'", "x" * 240])
def test_the_next_run_deletes_what_a_kill_left_beside_the_export(env, monkeypatch, name):
    (env.tmp / "real/sub").mkdir(parents=True)
    (env.tmp / "link").symlink_to("real")
    monkeypatch.chdir(env.tmp / "real/sub")
    monkeypatch.setattr(ve, "free_space", lambda folder: 1 << 20 if folder == ve.TEMPORARY else 1 << 35)
    root = env.tmp / "real/sub"
    mine, own, other = root / (ve._beside(Path(name)) + "abcdefg_"), root / f".{name[:99]}-scratch-old", root / (
        ve._beside(Path(name + "2")) + "abcdefgh")
    for folder in (mine, own, other):
        folder.mkdir()
        (folder / "x").write_bytes(b"x")
    env.script.undecompiled = {2}
    # A relative path, and one through a link: the folder that is in use must stay.
    assert ve.run(args(env, scratch_dir=None, output=Path(name)))["state"] == "complete"
    assert not mine.exists() and own.exists() and other.exists()
    mine.mkdir()
    env.script.undecompiled = set()
    assert refill(env, scratch_dir=None, output=env.tmp / "link/sub" / name)["decompile_errors"] == 0
    assert not mine.exists() and own.exists() and other.exists()
    assert len(list(root.glob("spt-scratch-*"))) == 1
    java = shlex.split(env.environments[0]["JAVA_TOOL_OPTIONS"])
    assert java[0].startswith(f"-Duser.home={root}/spt-scratch-") and java[1].startswith("-Djava.io.tmpdir=")


@pytest.mark.parametrize("name", ["a b", ".cache"])
def test_no_folder_that_ghidra_cannot_take_is_used(env, monkeypatch, name):
    monkeypatch.setattr(ve, "TEMPORARY", env.tmp / "scratch")
    monkeypatch.setattr(ve, "free_space", lambda folder: 1 if folder == env.tmp / "scratch" else 1 << 35)
    (env.tmp / name).mkdir()
    given = args(env, scratch_dir=None, output=env.tmp / name / "export")
    with ve.scratch_folder(given, given.output, 1 << 30) as root:
        assert root.parent == env.tmp / "scratch"


def test_a_full_tmp_names_the_option(tmp_path, monkeypatch):
    monkeypatch.setattr(ve, "TEMPORARY", tmp_path)
    monkeypatch.setattr(ve.shutil, "disk_usage", lambda folder: SimpleNamespace(free=904 << 20, total=1 << 30))
    (tmp_path / "log").write_bytes(b"No space left on device\n")
    text = ve.why_failed("another fault", 1, tmp_path / "log", 0, 2048, folders=(tmp_path / "spt-verbose-1",))
    assert "--scratch-dir" in text and "now that Ghidra's temporary files are gone" in text and "make room" not in text


def test_c_without_its_uses_of_memory_is_a_gap_if_the_time_ran_out(env, monkeypatch):
    plain, lost = record, True

    def without(kind, index):
        row = plain(kind, index)
        if lost and kind == "function" and index == 3:
            row["memory"] = {"status": "error", "accesses": [], "addresses": []}
        return row

    monkeypatch.setitem(globals(), "record", without)
    env.script.hurried = {3}
    result = ve.run(args(env))
    item, = records(env.tmp / "export")[0]["untrusted_c"]
    assert (item["grade"], item["reasons"], item["limit_seconds"]) == ("partial", ["no_memory_uses"], 120)
    assert result["fill_gaps"][-2:] == ["--function-timeout", "10m"]
    env.script.hurried, lost = set(), False
    result = refill(env)
    assert result["partial_c"] == 0 and result["fill_gaps"] is None
    assert records(env.tmp / "export")[0]["runs"][-1]["gaps"]["filled"] == 1


def test_c_without_a_syntax_tree_is_listed_but_no_gap(env, monkeypatch):
    plain = record

    def without(kind, index):
        row = plain(kind, index)
        if kind == "function" and index == 3:
            row["memory"] = {"status": "no_syntax_tree", "accesses": [], "addresses": []}
        return row

    monkeypatch.setitem(globals(), "record", without)
    result = ve.run(args(env))
    item, = records(env.tmp / "export")[0]["untrusted_c"]
    assert (item["grade"], item["reasons"]) == ("partial", ["no_memory_uses"])
    assert result["partial_c"] == 1 and result["fill_gaps"] is None
    # The analyzed program is gone, so the report must not send anybody to it.
    assert not (env.tmp / "export" / ve.PROJECT).exists()
    assert json.loads((env.tmp / "export/check.json").read_bytes()) == export_check.check(env.tmp / "export")


@pytest.mark.parametrize("kind_of_error", ["java.lang.IllegalStateException", gaps.MEMORY, "invalid", "no C"])
@pytest.mark.parametrize("before", ["blank", "timed out"])
def test_the_next_command_differs_when_another_try_failed(env, monkeypatch, kind_of_error, before):
    """Otherwise a person could run the same command for ever."""
    plain, failing = record, False

    def fails(kind, index):
        row = plain(kind, index)
        if failing and kind == "function" and index == 3 and kind_of_error == "invalid":
            row["callers"] = "none"
        elif failing and kind == "function" and index == 3 and kind_of_error == "no C":
            row["decompiled"].update(c=None, signature=None, error="Low-level Error", tried=["no_types"], way=None)
        elif failing and kind == "function" and index == 3:
            row = {**{key: row[key] for key in ("format", "kind", "id", "name")}, "status": "error", "stage": "decompile",
                   "error": {"type": kind_of_error, "message": None}}
        return row

    if before == "timed out":
        env.script.slow = {3}
    else:
        env.script.blank, env.script.hurried, env.script.tried = {3}, {3}, TRIED
    assert "10m" in ve.run(args(env, heap_mb=ve.MAX_HEAP_MB))["fill_gaps"]
    monkeypatch.setitem(globals(), "record", fails)
    env.script.slow, env.script.blank, env.script.hurried, env.script.tried, failing = set(), set(), set(), {}, True
    result = refill(env, heap_mb=ve.MAX_HEAP_MB)
    # An error in place of a function that only ran out of time says that more time does not help.
    again = before == "blank" or kind_of_error == "invalid"
    assert "50m" in result["fill_gaps"] if again else result["fill_gaps"] is None
    assert result["unusable_c"] == (before == "blank")


def test_an_export_ends_with_a_sqlite_file_that_has_all_of_it(env, capfd):
    result = ve.run(args(env))
    root = env.tmp / "export"
    file = root / "export.sqlite"
    assert result["sqlite"] == {"state": "done", "file": "export.sqlite", "message": None, "old_file": False, "moved": None}
    ghidra_sqlite.write_json(file, env.tmp / "back")
    for part in json.loads((root / "manifest.json").read_bytes())["parts"]:
        assert (env.tmp / "back" / part["path"]).read_bytes() == (root / part["path"]).read_bytes()
    assert (env.tmp / "back/manifest.json").read_bytes() == (root / "manifest.json").read_bytes()
    assert file.stat().st_mode & 0o777 == 0o600 and [path.name for path in root.glob("export.sqlite?*")] == ["export.sqlite.sha256"]
    assert "export.sqlite has all of the export" in ve.summary(result) and beat(root)["phase"] == "finished"
    # The check has the same answer in both places.
    with ghidra_sqlite.opened(file) as db:
        assert db.execute("SELECT headline FROM program").fetchone()[0] == result["check"]["headline"]


def test_an_export_without_the_sqlite_file_stays_without_it(env):
    env.script.slow = {3}
    result = ve.run(args(env, no_sqlite=True))
    assert result["sqlite"]["state"] == "off" and not (env.tmp / "export/export.sqlite").exists() and env.script.saves == 0
    steps = json.loads((env.tmp / "export/check.json").read_text())["next"]
    assert [step["arguments"] for step in steps if step["code"] == "fill_gaps"] == [result["fill_gaps"]]
    assert result["fill_gaps"][-1] == "--no-sqlite" and "sqlite" not in ve.summary(result).replace("--no-sqlite", "")
    env.script.slow = {3}
    (env.tmp / "export/export.sqlite.new").write_bytes(b"half")     # A run without the option was killed.
    refill(env, no_sqlite=True)
    assert not list((env.tmp / "export").glob("*.sqlite*"))
    env.script.slow = set()
    refill(env)     # Without the option it comes.
    assert (env.tmp / "export/export.sqlite").exists()


def test_filled_gaps_reach_the_sqlite_file_with_what_was_there_before(env):
    env.script.slow = {3}
    ve.run(args(env))
    file, env.script.slow = env.tmp / "export/export.sqlite", set()
    old, real = file.read_bytes(), env.script.save
    env.script.save = lambda child: -9
    with ghidra_sqlite.opened(file) as db:
        assert db.execute("SELECT count(*) FROM gap").fetchone()[0] == 1
    result = refill(env)
    # The old file stays, and nobody takes it for a new one.
    assert result["timeouts"] == 0 and result["sqlite"]["state"] == "failed" and result["sqlite"]["old_file"] and file.read_bytes() == old
    assert "The export.sqlite that is there is older than the export." in ve.summary(result)
    env.script.save = real
    assert ghidra_sqlite.save(file, env.tmp / "export")["updated"] == 1
    with ghidra_sqlite.opened(file) as db:
        assert db.execute("SELECT count(*) FROM gap").fetchone()[0] == 0 and db.execute("SELECT count(*) FROM export_run").fetchone()[0] == 2


def without_json(root):
    """Leave of an export what the SQLite file does not have: only the saved analysis."""
    for name in ("records", "derived"):
        shutil.rmtree(root / name, ignore_errors=True)
    for path in root.iterdir():
        if path.is_file() and not path.name.startswith("export.sqlite"):
            path.unlink()


def test_gaps_are_filled_from_the_sqlite_file_and_the_project_alone(env):
    with_gaps(env)
    root = env.tmp / "export"
    shutil.copytree(root, env.tmp / "other")
    without_json(root)
    report = export_check.check(root)
    assert [step["code"] for step in report["next"]][:1] == ["fill_gaps"] and not report["damage"]["count"]
    result = refill(env)
    assert result["timeouts"] == 0 and result["sqlite"]["state"] == "done"
    ve.run(args(env, "clean"))
    assert records(root)[1] == records(env.tmp / "clean")[1]
    with ghidra_sqlite.opened(root / "export.sqlite") as db:
        assert db.execute("SELECT count(*) FROM export_run").fetchone()[0] == 2 and not db.execute("SELECT count(*) FROM gap").fetchone()[0]


@pytest.mark.parametrize("stop", [1, 2, 3, 4])
def test_a_kill_while_the_json_is_written_back_costs_nothing(env, monkeypatch, stop):
    with_gaps(env)
    root, real, count = env.tmp / "export", os.replace, 0
    without_json(root)

    def killed(source, target):
        nonlocal count
        if Path(source).parent.name == gaps.FROM_FILE:
            count += 1
            if count == stop:
                raise KeyboardInterrupt
        return real(source, target)

    monkeypatch.setattr(gaps.os, "replace", killed)
    with pytest.raises(KeyboardInterrupt):
        refill(env)
    assert export_check.check(root)["source"]["form"] == "sqlite"       # Whoever reads it now still gets the export.
    monkeypatch.setattr(gaps.os, "replace", real)
    assert refill(env)["timeouts"] == 0


@pytest.mark.parametrize("lacks", ["part", "checkpoint", "both", "manifest"])
@pytest.mark.parametrize("stop", [None, 1, 2, 3])
def test_json_that_lacks_a_part_is_written_back_before_a_refill(env, monkeypatch, stop, lacks):
    with_gaps(env)
    root, real, count = env.tmp / "export", os.replace, 0
    if lacks in ("part", "both"):
        next((root / "records").iterdir()).unlink()
    if lacks in ("checkpoint", "both"):
        (root / "checkpoint.json").unlink()
    if lacks == "manifest":     # A copy that stopped. The checkpoint still says which export this is.
        (root / "manifest.json").write_bytes((root / "manifest.json").read_bytes()[:100])

    def killed(source, target):
        nonlocal count
        if Path(source).parent.name == gaps.FROM_FILE:
            count += 1
            if count == stop:
                raise KeyboardInterrupt
        return real(source, target)

    monkeypatch.setattr(gaps.os, "replace", killed)
    if stop:
        with pytest.raises(KeyboardInterrupt):
            refill(env)
        assert export_check.check(root)["finished"]
    monkeypatch.setattr(gaps.os, "replace", real)
    assert refill(env)["timeouts"] == 0 and not (root / gaps.FROM_FILE).exists()
    ve.run(args(env, "clean"))
    assert records(root)[1] == records(env.tmp / "clean")[1]


def test_a_cut_manifest_of_a_newer_export_is_not_taken_for_the_file(env, monkeypatch):
    with_gaps(env)
    root = env.tmp / "export"
    real = ve._write_sqlite
    monkeypatch.setattr(ve, "_write_sqlite", lambda *_: {"state": "failed", "file": None, "message": "the disk is full", "old_file": True, "moved": None})
    assert refill(env)["timeouts"] == 0
    monkeypatch.setattr(ve, "_write_sqlite", real)
    (root / "manifest.json").write_bytes((root / "manifest.json").read_bytes()[:100])
    before, report = snapshot(root), export_check.check(root)
    assert report["source"]["other"]["state"] == "unclear" and "json_unclear" in {item["code"] for item in report["findings"]}
    assert not [step for step in report["next"] if step["code"] == "fill_gaps"]
    with pytest.raises(ve.ExportError, match="nobody can say whether the JSON files are newer"):
        refill(env)
    assert before == {name: data for name, data in snapshot(root).items() if name in before}


def test_a_refill_says_that_the_history_is_not_proven(env):
    with_gaps(env)
    root = env.tmp / "export"
    with sqlite3.connect(root / "export.sqlite") as db:
        db.execute("UPDATE export_run SET label = 'not mine'")
    db.close()
    result = refill(env)
    assert "nobody can say whether its history" in result["sqlite"]["message"]
    told = answers.check(job_answers.done("export-verbose", result))
    assert "HISTORY_UNPROVEN" in {gap["code"] for gap in told["gaps"]}
    told = answers.check(job_answers.done("check-export", export_check.check(root / "export.sqlite")))
    assert "HISTORY_UNPROVEN" in {gap["code"] for gap in told["gaps"]} and told["data"]["source"]["form"] == "sqlite"
    assert "history_unproven" in {item["code"] for item in export_check.check(root / "export.sqlite")["findings"]}


def test_a_lock_while_the_json_is_written_back_is_no_reason_to_start_again(env, monkeypatch):
    with_gaps(env)
    root = env.tmp / "export"
    without_json(root)

    def locked(*_):
        raise ghidra_sqlite.Busy("export.sqlite cannot be read: database is locked")

    with monkeypatch.context() as patch:
        patch.setattr(ghidra_sqlite, "write_json", locked)
        with pytest.raises(ve.ExportError) as exc:
            refill(env)
    assert exc.value.code == "EXPORT_BUSY" and refill(env)["timeouts"] == 0


def test_a_sqlite_file_that_this_user_may_not_read_is_no_matter_of_waiting(env, monkeypatch):
    with_gaps(env)

    def refused(*_):
        raise PermissionError

    monkeypatch.setattr(gaps.export_source, "File", refused)
    with pytest.raises(ve.ExportError, match="make it readable") as exc:
        refill(env)
    assert exc.value.code == "EXPORT_UNREADABLE"
    without_json(env.tmp / "export")
    with pytest.raises(ve.ExportError, match="permissions") as exc:
        refill(env)
    assert exc.value.code == "EXPORT_UNREADABLE"


def test_a_damaged_line_in_the_sqlite_file_is_said(env):
    with_gaps(env)
    root = env.tmp / "export"
    without_json(root)
    with sqlite3.connect(root / "export.sqlite") as db:
        db.execute("UPDATE record SET line = x'ffffffff' WHERE position = 0")
    db.close()
    with pytest.raises(ve.ExportError, match="cannot be used"):
        refill(env)


def test_a_refill_does_not_undo_a_newer_export_in_the_sqlite_file(env):
    with_gaps(env)
    root = env.tmp / "export"
    shutil.copytree(root, env.tmp / "before")
    assert refill(env)["timeouts"] == 0
    # Somebody puts the JSON of before back.
    for name in ("records", "derived", "manifest.json", "checkpoint.json"):
        if (root / name).is_dir():
            shutil.rmtree(root / name)
        if (old := env.tmp / "before" / name).is_dir():
            shutil.copytree(old, root / name)
        elif old.exists():
            shutil.copy(old, root / name)
    before = snapshot(root)
    assert not [step for step in export_check.check(root)["next"] if step["code"] == "fill_gaps"]
    with pytest.raises(ve.ExportError) as exc:
        refill(env)
    assert "of an older export than export.sqlite" in exc.value.message
    assert before == {name: data for name, data in snapshot(root).items() if name in before}


def test_a_sqlite_file_alone_says_what_filling_its_gaps_lacks(env):
    with_gaps(env)
    root = env.tmp / "export"
    without_json(root)
    shutil.rmtree(root / "project")
    before = snapshot(root)
    assert "project_missing" in [step["code"] for step in export_check.check(root)["next"]]
    with pytest.raises(ve.ExportError) as exc:
        refill(env)
    assert exc.value.code == "INVALID_CHECKPOINT" and "put the project folder of this export beside export.sqlite" in exc.value.message
    assert before == {name: data for name, data in snapshot(root).items() if name in before}


@pytest.mark.parametrize(("code", "says", "tells"), [
    (1, "The new file could not be written. Is the disk full?\n", "was not written: The new file could not be written. Is the disk full?"),
    (1, "", "was not written: that step failed."), (-9, "", "perhaps because the memory ran out"), (1, "\x1b[31mred", "[31mred")])
def test_an_export_is_never_lost_for_its_sqlite_file(env, code, says, tells):
    def fails(child):
        (child.output / "export.sqlite.new").write_bytes(b"half")
        child.options["stderr"].write(says.encode())
        child.options["stderr"].flush()
        return code

    env.script.save = fails
    result = ve.run(args(env))
    root = env.tmp / "export"
    assert (result["state"], result["check"]["state"], result["sqlite"]["state"]) == ("complete", "done", "failed")
    page = ve.summary(result)
    assert tells in page and "\x1b" not in page
    assert not list(root.glob("export.sqlite*")) and beat(root)["phase"] == "finished"


def test_a_stop_skips_only_the_sqlite_file(env):
    def slow(child):
        if not env.script.killed:
            (child.output / "export.sqlite.new").write_bytes(b"half")
            signal.raise_signal(signal.SIGINT)
            raise ve.subprocess.TimeoutExpired("save", 1)
        return -9

    env.script.save = slow
    result = ve.run(args(env))
    assert (result["check"]["state"], result["sqlite"]["state"], env.script.killed > 0) == ("done", "stopped", True)
    # The run has told its end, so there is nothing left to stop.
    assert signal.getsignal(signal.SIGINT) is signal.SIG_IGN and not list((env.tmp / "export").glob("export.sqlite*"))
    assert "export.sqlite was not written: you stopped it." in ve.summary(result)
    # Who stopped the check does not wait for this either.
    env.script.killed, saves = 0, env.script.saves

    def stopped(child):
        signal.raise_signal(signal.SIGTERM)
        return -9

    env.script.check = stopped
    result = ve.run(args(env, "second"))
    assert (result["check"]["state"], result["sqlite"]["state"], env.script.saves) == ("stopped", "stopped", saves)


def test_the_real_writer_of_the_sqlite_file_says_how_far_it_is(env, monkeypatch, capfd):
    ve.run(args(env, no_sqlite=True))
    capfd.readouterr()
    monkeypatch.undo()
    output, kept, answers, real = env.tmp / "export", [], [], ve._sqlite_step

    def step(answer):
        if not kept:
            kept.append(open(os.dup(answer.fileno()), "rb"))    # noqa: SIM115 # The export closes its own.
        answers.append(real(answer))
        return answers[-1]

    monkeypatch.setattr(ve, "_sqlite_step", step)
    result = ve._write_sqlite(output, args(env), ve.Watch(output, started=time.monotonic()), 20)
    assert result["state"] == "done" and answers[0] == {"step": "sqlite"}, result
    # The writer can be done before anyone looks a second time. So look here at all that it wrote, as it stood after each line.
    with kept[0] as stream, (env.tmp / "said").open("w+b") as so_far:
        stream.seek(0)
        for line in stream:
            so_far.write(line)
            so_far.flush()
            answers.append(real(so_far))
    assert any(step.get("detail") and step["total"] for step in answers)
    with ghidra_sqlite.opened(output / "export.sqlite") as db:
        assert db.execute("SELECT count(*) FROM record").fetchone()[0] == 20


def test_how_far_the_sqlite_file_is_comes_from_the_last_whole_line(tmp_path):
    with (tmp_path / "said").open("w+b") as stream:
        assert ve._sqlite_step(stream) == {"step": "sqlite"}
        stream.write(b"x" * 5000 + b'\n{"part":"reading the records","done":5,"total":20}\n{"part":"li')
        stream.flush()
        place = stream.tell()
        assert ve._sqlite_step(stream) == {"step": "sqlite", "detail": "reading the records", "done": 5, "total": 20} and stream.tell() == place
        stream.write(b"\n[]\n")
        stream.flush()
        assert ve._sqlite_step(stream) == {"step": "sqlite"}
    watch = ve.Watch(None)
    assert watch.beat("checking", step={"step": "sqlite", "detail": "reading the records", "done": 5, "total": 20})["step"]["text"] == \
        "writing export.sqlite: reading the records, 5 of 20 (25%)"


def test_a_stop_after_the_sqlite_file_is_whole_does_not_call_it_missing(env):
    def late(child):
        child.answer()
        signal.raise_signal(signal.SIGTERM)
        return -9

    env.script.save = late
    result = ve.run(args(env))
    assert result["sqlite"] == {"state": "done", "file": "export.sqlite", "message": None, "old_file": False, "moved": None}


def test_a_sqlite_file_of_another_version_makes_room_for_a_new_one(env):
    env.script.slow = {3}
    ve.run(args(env))
    root, env.script.slow = env.tmp / "export", set()
    (root / "export-old-1.sqlite").write_bytes(b"older still")
    with contextlib.closing(sqlite3.connect(root / "export.sqlite")) as db:
        db.execute("PRAGMA user_version = 1")
    old = (root / "export.sqlite").read_bytes()
    result = refill(env)
    assert result["sqlite"]["state"] == "done" and ghidra_sqlite.holds(root / "export.sqlite", root)
    assert (root / "export-old-2.sqlite").read_bytes() == old and (root / "export-old-1.sqlite").read_bytes() == b"older still"
    assert "is now export-old-2.sqlite." in ve.summary(result)


def test_a_refill_does_not_write_through_a_second_name_of_the_new_sqlite_file(env):
    env.script.slow = {3}
    ve.run(args(env))
    mine = env.tmp / "mine"
    mine.write_text("precious")
    os.link(mine, env.tmp / "export/export.sqlite.new")
    with pytest.raises(ve.ExportError, match="second name"):
        refill(env)
    assert mine.read_text() == "precious"


def test_a_sqlite_file_that_somebody_uses_or_may_not_read_stays_and_ends_no_export(env, monkeypatch):
    env.script.slow = {3}
    ve.run(args(env))
    root, env.script.slow = env.tmp / "export", set()
    old, connect = (root / "export.sqlite").read_bytes(), sqlite3.connect

    def locked(*place, **options):
        failed = sqlite3.OperationalError("database is locked")
        failed.sqlite_errorcode = sqlite3.SQLITE_BUSY
        raise failed

    monkeypatch.setattr(ghidra_sqlite.sqlite3, "connect", locked)
    # Nobody knows whether it has a newer export than the JSON, so nothing is filled yet.
    with pytest.raises(ve.ExportError, match="nobody can say whether export.sqlite has a newer export") as busy:
        refill(env)
    assert busy.value.code == "EXPORT_BUSY"
    looked = gaps._from_file

    def opened(output):
        monkeypatch.setattr(ghidra_sqlite.sqlite3, "connect", connect)
        looked(output)
        monkeypatch.setattr(ghidra_sqlite.sqlite3, "connect", locked)

    monkeypatch.setattr(gaps, "_from_file", opened)
    result = refill(env)
    monkeypatch.setattr(ghidra_sqlite.sqlite3, "connect", connect)
    assert (result["timeouts"], result["sqlite"]["state"], result["sqlite"]["old_file"]) == (0, "failed", True)
    assert "database is locked" in result["sqlite"]["message"] and beat(root)["phase"] == "finished" and not (root / "gaps").exists()
    assert (root / "export.sqlite").read_bytes() == old and not list(root.glob("export-old*"))


@pytest.mark.parametrize("name", ["export.sqlite", "export.sqlite.new"])
@pytest.mark.parametrize("link", [os.symlink, os.link])
def test_a_link_in_an_export_from_somebody_else_leads_nowhere(env, name, link):
    env.script.crash_after = 16
    with pytest.raises(ve.ExportError):
        ve.run(args(env))
    mine = env.tmp / "mine"
    mine.write_text("precious")
    link(mine, env.tmp / "export" / name)
    result = ve.run(args(env, resume=True))
    assert mine.read_text() == "precious" and result["state"] == "complete"
    # A link with the name of the file itself makes room. The other one has to be deleted by hand.
    assert result["sqlite"]["state"] == ("done" if name == "export.sqlite" else "failed")


@pytest.mark.parametrize("harm", ["pages", "row", "lines", "digest", "manifest", "text", "path"])
def test_a_damaged_sqlite_file_makes_room_too(env, harm):
    env.script.slow = {3}
    ve.run(args(env))
    root, env.script.slow = env.tmp / "export", set()
    file = root / "export.sqlite"
    if harm == "pages":
        with file.open("r+b") as stream:
            stream.seek(8192)
            stream.write(b"\xff" * (file.stat().st_size - 8192))
    else:
        with contextlib.closing(sqlite3.connect(file)) as db:
            db.execute({"row": "DELETE FROM program", "lines": "UPDATE record SET line = x'ffff'",
                        "digest": "UPDATE record SET digest = x'00'", "text": "UPDATE record SET key = CAST(x'ff' || key AS TEXT)",
                        "path": "UPDATE program SET manifest = CAST(x'ff' AS TEXT)", "manifest": "UPDATE program SET manifest = '{'"}[harm])
            db.commit()
    result = refill(env)
    assert result["sqlite"]["state"] == "done" and ghidra_sqlite.holds(file, root), result["sqlite"]
    assert (root / "export-old-1.sqlite").exists() and result["sqlite"]["moved"] == "export-old-1.sqlite"


def test_a_stop_between_the_check_and_the_sqlite_file_is_not_lost(env, monkeypatch):
    real = shutil.rmtree

    def slow(path, *more, **options):
        if Path(path) == env.tmp / "export/project":
            signal.raise_signal(signal.SIGTERM)
        real(path, *more, **options)

    monkeypatch.setattr(ve.shutil, "rmtree", slow)
    monkeypatch.setattr(ve, "unusable", lambda _: 0)
    result = ve.run(args(env))
    assert (result["state"], result["check"]["state"], result["sqlite"]["state"], env.script.saves) == ("complete", "done", "stopped", 0)
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN and beat(env.tmp / "export")["phase"] == "finished"


def test_a_stop_still_says_where_the_old_sqlite_file_went(env):
    env.script.slow = {3}
    ve.run(args(env))
    root, env.script.slow = env.tmp / "export", set()
    (root / "export.sqlite").write_bytes(b"no database" * 1000)

    def stopped(child):
        child.options["stdout"].write(b'{"moved":"export-old-1.sqlite"}\n')
        child.options["stdout"].flush()
        os.rename(root / "export.sqlite", root / "export-old-1.sqlite")
        signal.raise_signal(signal.SIGINT)
        return -9

    env.script.save = stopped
    page = ve.summary(refill(env))
    assert "you stopped it." in page and "is now export-old-1.sqlite." in page


def test_what_a_kill_during_the_sqlite_file_left_goes_away_and_the_next_run_says_what_to_do(env):
    def dead(child):
        (child.output / "export.sqlite.new").write_bytes(b"half")
        raise Killed

    env.script.save = dead
    for name, how in (("a", {"resume": True}), ("b", {"fill_gaps": True, "file": None})):
        with pytest.raises(Killed):
            ve.run(args(env, name))
        with pytest.raises(ve.ExportError, match="ghidra_sqlite save EXPORT") as exc:
            ve.run(args(env, name, **how))
        assert exc.value.code == "ALREADY_COMPLETE" and not (env.tmp / name / "export.sqlite.new").exists()
        with pytest.raises(ve.ExportError) as exc:
            ve.run(args(env, name, **how))
        assert "sqlite" not in exc.value.message


def test_the_new_name_of_an_old_sqlite_file_survives_the_retry(env):
    env.script.needs = {1: 600}
    ve.run(args(env, function_seconds=1.0))
    (env.tmp / "export/export.sqlite").write_bytes(b"no database" * 1000)
    result = ve.run(args(env, file=None, fill_gaps=True, retry_slow=True, function_seconds=150.0))
    assert result["timeouts"] == 0 and env.script.saves == 3
    assert result["sqlite"] == {"state": "done", "file": "export.sqlite", "message": None, "old_file": False, "moved": "export-old-1.sqlite"}


def test_an_old_sqlite_file_that_is_not_the_reason_keeps_its_name(env, monkeypatch):
    env.script.slow = {3}
    ve.run(args(env))
    root, env.script.slow = env.tmp / "export", set()
    old = (root / "export.sqlite").read_bytes()

    def fails(*_):
        raise KeyError("of the export")

    monkeypatch.setattr(ghidra_sqlite._Builder, "layouts", fails)
    result = refill(env)["sqlite"]
    assert (result["state"], result["old_file"], result["moved"]) == ("failed", True, None) and "cannot read: KeyError" in result["message"]
    assert (root / "export.sqlite").read_bytes() == old and not list(root.glob("export-old*"))


def test_a_read_only_sqlite_file_is_brought_up_to_date_and_stays_read_only(env):
    env.script.slow = {3}
    ve.run(args(env))
    file, env.script.slow = env.tmp / "export/export.sqlite", set()
    file.chmod(0o444)
    assert refill(env)["sqlite"]["state"] == "done" and file.stat().st_mode & 0o777 == 0o444


@pytest.mark.parametrize("ends", ["done", "off", "stopped", "failed"])
def test_the_answer_of_an_export_says_what_became_of_its_sqlite_file(env, monkeypatch, capfd, ends):
    def stopped(child):
        if not env.script.killed:
            signal.raise_signal(signal.SIGINT)
            raise ve.subprocess.TimeoutExpired("save", 1)
        return -9

    env.script.save = {"stopped": stopped, "failed": lambda _: -9}.get(ends, env.script.save)
    result = ve.run(args(env, no_sqlite=ends == "off"))
    told = answers.check(job_answers.exported(result))
    gaps = [item for item in told["gaps"] if item["code"] == "SQLITE_NOT_WRITTEN"]
    assert (told["error"], told["data"]["sqlite"]["state"], len(gaps)) == (None, ends, int(ends in ("stopped", "failed")))
    assert (env.tmp / "export/export.sqlite").exists() == (ends == "done") and (env.tmp / "export/manifest.json").exists()
    last = answers.check(json.loads((env.tmp / "export/heartbeat.json").read_bytes()))
    assert last["status"] != "running" and last["gaps"] == told["gaps"]


def test_an_older_sqlite_file_is_a_gap_also_if_it_was_left_out(env):
    env.script.slow = {3}
    ve.run(args(env))
    env.script.slow = set()
    told = answers.check(job_answers.exported(refill(env, no_sqlite=True)))
    assert (told["data"]["sqlite"]["state"], told["data"]["sqlite"]["old_file"]) == ("off", True)
    assert [item["message"] for item in told["gaps"] if item["code"] == "SQLITE_NOT_WRITTEN"] == [
        "The SQLite file was not written: --no-sqlite left it out. The export is complete without it. "
        "The export.sqlite that is there is older than the export."]


def test_a_stop_right_after_the_last_heartbeat_of_the_other_try_hides_nothing(env, monkeypatch):
    real = ve.Watch.release

    def release(watch):
        real(watch)
        if watch.finished:
            signal.raise_signal(signal.SIGINT)

    monkeypatch.setattr(ve.Watch, "release", release)
    env.script.needs = {1: 600}
    result = ve.run(args(env, function_seconds=1.0, retry_slow=True))
    signal.raise_signal(signal.SIGINT)
    assert result["state"] == "complete" and beat(env.tmp / "export")["phase"] == "finished"


def test_a_stop_as_the_other_try_takes_over_the_signals_is_told(env, monkeypatch):
    real, sent = signal.signal, []

    def take(number, handler):
        before = real(number, handler)
        if getattr(handler, "__qualname__", "").startswith("_guarded.") and not sent:
            sent.append(number)
            signal.raise_signal(number)
        return before

    monkeypatch.setattr(signal, "signal", take)
    env.script.needs = {1: 600}
    with pytest.raises(ve.ExportError) as exc:
        ve.run(args(env, function_seconds=1.0, retry_slow=True))
    assert sent and exc.value.code == "STOPPED" and beat(env.tmp / "export")["phase"] == "stopped"
