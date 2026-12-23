"""Old contracts and opt-in reader capabilities on Linux."""

import argparse
import json
import os
import sys
from pathlib import Path

import pytest

from commands.ghidra_reader import __main__ as cli
from commands.ghidra_reader import (build, checkpoint, definitions, diagnostics, research, responses, routes,
                                    runtime, service, snapshot, transport)
from scripts import reader_component as sender
from test_reader_snapshot import Listing, stage


def test_declaration_and_offline_discovery(monkeypatch, capsys):
    expected = json.loads((sender.ROOT / sender.DECLARATION).read_bytes())
    assert sender.DECLARATION in build.SOURCES
    assert expected["schema"] == "spt.reader-compatibility/1" and expected["component"] == sender.COMPONENT
    # A 0.x preview candidate takes a minor step, also for a breaking change.
    assert expected["previous"] == "0.10.0-dev.1" and expected["change"] == "minor"
    assert expected["candidate"] == "0.11.0-dev.1"
    assert expected["backend_log"] == {
        "stability": "experimental", "default": False, "enable": "--backend-log",
        "commands": ["mcp", "repositories", "browse", "read", "export"],
        "max_bytes": transport.PrivateLog.MAX_BYTES,
    }
    assert expected["legacy_impact"] == "additive"
    # The reason must say what a caller can meet that it did not meet before.
    assert all(text in expected["reason"] for text in (
        "export-verbose", "--repository", "experimental", "ca.crt is optional", "not started with -u",
        "LOGIN_REFUSED", "CERTIFICATE_NOT_TRUSTED", "SERVER_NOT_FOUND", "stays spt.tool-result/2",
        "all tools keep their arguments and replies"))
    assert expected["contracts"]["tool_result"] == "spt.tool-result/2"
    assert expected["platform"] == "linux/amd64"
    assert expected["base_os"] == "rockylinux-8.10"
    assert expected["local_batch"] == {
        "stability": "experimental", "default": False,
        "commands": ["analyze", "run-script"], "server_access": False,
    }
    assert expected["local_analyst"] == {
        "stability": "experimental", "default": False,
        "commands": ["headless", "bridge"],
        "server_writes_allowed": False, "loopback_only": True,
    }
    monkeypatch.setattr(service, "execute", lambda *_: pytest.fail("unexpected session"))
    monkeypatch.setattr(runtime, "doctor", lambda: pytest.fail("doctor is a separate contract"))
    monkeypatch.setenv("HOME", "offline")
    monkeypatch.setattr(sys, "argv", ["reader", "version"])
    previous = os.umask(0o077)
    try:
        assert cli.main() == 0
    finally:
        os.umask(previous)
    output = capsys.readouterr()
    assert not output.err and len(output.out.splitlines()) == 1
    assert json.loads(output.out) == {"status": "ok", "result": expected, "error": None}


def test_old_tools_and_export_keep_their_contracts(tmp_path, monkeypatch):
    info = json.loads((sender.ROOT / sender.DECLARATION).read_bytes())["contracts"]
    assert info["default_tools"] == list(routes.TOOLS) == [
        "repositories", "browse", "open_program", "programs", "functions", "close_program"]
    assert info["mcp_server_version"] == runtime.VERSION == info["producer_version"] == "1.0.0"
    assert info["functions"] == {"max_limit": 20, "offset": "requested_start",
                                 "continue_with": "next_offset", "stop_on": None}
    assert info["functions"]["max_limit"] == snapshot.LIMIT == routes.TOOLS["functions"][1]["limit"]["maximum"]
    assert info["tool_result"] == responses.response("repositories")["schema"] == "spt.tool-result/2"
    # Why the result schema stepped to /2: an error may carry a fixed reason and a
    # session marker, and two routes that cannot page may say "truncated".
    assert info["errors"] == {"fields": ["code", "reason", "session"], "reasons": list(responses.REASONS),
                              "session": ["open", "ended"]}
    assert info["truncated_status"] == [tool for tool in routes.TOOLS
                                        if "truncated" in responses.output_schema(tool)["properties"]["status"]["enum"]]
    for tool in routes.available(True):
        assert {"ok", "empty", "partial", "error"} <= set(responses.output_schema(tool)["properties"]["status"]["enum"])
    assert responses.response("functions", error="TIMEOUT") == {
        "schema": "spt.tool-result/2", "tool": "functions", "kind": "function", "status": "error",
        "source": None, "records": [], "page": None, "error": {"code": "TIMEOUT"}}
    monkeypatch.setattr(runtime, "build_id", lambda: "b" * 64)
    selected, spool = stage(Listing(21))
    target = tmp_path / "snapshot"
    snapshot.publish(target, selected, spool)
    manifest = json.loads((target / "spt-export.json").read_bytes())
    assert manifest["contract"] == info["export"] == "spt.export/1-draft"
    assert manifest["profile"] == info["listing"] == "ghidra.listed-functions.v1"
    assert manifest["producer"] == {"id": "ghidra-reader", "version": "1.0.0+" + "b" * 64}


def test_data_tools_declaration_matches_the_routes():
    info = json.loads((sender.ROOT / sender.DECLARATION).read_bytes())["data_tools"]
    assert info["default"] is False and info["enable"] == "mcp --with-data"
    assert info["tools"] == list(routes.DATA_TOOLS)
    layout = info["struct_layout"]
    assert layout["max_fields"] == responses.FIELD_PAGE == 256
    assert layout["continue_with"] == "next_cursor" and layout["stop_on"] is None
    # Every layout record must carry the declared keys.
    record = responses.output_schema("struct_layout")["properties"]["records"]["items"]
    assert layout["record_keys"] == list(responses.LAYOUT_KEYS)
    assert set(layout["record_keys"]) <= set(record["required"])
    assert layout["nested_calls_per_reply"] == definitions.NESTED_CALLS
    schema = routes.input_schema("struct_layout")
    assert sorted(layout["optional_arguments"]) == sorted(set(schema["properties"]) - set(schema["required"]))
    assert schema["required"] == ["program_id", "name"]


def test_research_declaration_matches_the_registry_and_its_code_ships():
    info = json.loads((sender.ROOT / sender.DECLARATION).read_bytes())["research_tools"]
    assert info == {"stability": "experimental", "default": False, "enable": "mcp --research",
                    "tools": ["struct_layout", *research.TOOLS], "local_project": "--local-project",
                    "open_programs": 4,
                    "heap_mb": {"min": 512, "default": service.RESEARCH_HEAP_MB, "max": 32768}}
    assert {f"commands/ghidra_reader/{name}.py" for name in ("research", "research_find", "research_routes",
                                                       "local_project")} <= set(build.SOURCES)


def test_result_schema_is_two_and_one_is_gone():
    for tool in routes.available(True):
        schema = responses.output_schema(tool)
        assert schema["properties"]["schema"] == {"const": "spt.tool-result/2"}
        assert "spt.tool-result/1" not in json.dumps(schema)
        result = responses.response(tool, error="TIMEOUT", session="ended")
        assert result["schema"] == "spt.tool-result/2"
        with pytest.raises(ValueError):
            responses.validate_result(tool, {**result, "schema": "spt.tool-result/1"})


def export_options():
    parser = argparse.ArgumentParser()
    service.arguments(parser.add_subparsers(dest="task"))
    return parser, ["export", "--repository", "Weather", "--path", "/Indoor", "--revision", "3",
                    "--output", "/artifacts/new"]


def test_recovery_contract_requires_explicit_selection():
    info = json.loads((sender.ROOT / sender.DECLARATION).read_bytes())["recovery"]
    assert info == {"stability": "experimental", "default": False, "enable": "export --checkpoint",
                    "resume": "--resume-sha256", "store": checkpoint.FORMAT, "progress": "spt.capture-progress/1",
                    "same_build_only": True, "session_seconds": {"min": 1, "default": 3600, "max": 86400}}
    parser, request = export_options()
    args = parser.parse_args(request)
    assert args.checkpoint is args.resume_sha256 is args.timeout_seconds is None
    assert args.diagnostics is args.operation_id is None
    args = parser.parse_args(request + ["--checkpoint", "/artifacts/pages", "--timeout-seconds", "31"])
    assert args.checkpoint == Path("/artifacts/pages") and args.timeout_seconds == 31


def test_legacy_output_abbreviation_remains_required_and_unambiguous():
    parser, request = export_options()
    without_output = request[:-2]
    assert parser.parse_args(without_output + ["--o", request[-1]]) == parser.parse_args(request)
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(without_output + ["--operation-id", "f" * 32])
    assert exc.value.code == 2


def test_diagnostics_contract_and_build_inputs():
    info = json.loads((sender.ROOT / sender.DECLARATION).read_bytes())["diagnostics"]
    assert "commands/ghidra_reader/diagnostics.py" in build.SOURCES
    assert info == {"stability": "experimental", "default": False,
                    "enable": "export --checkpoint --diagnostics", "correlate": "--operation-id",
                    "report": diagnostics.SCHEMA, "max_bytes": diagnostics.MAX_BYTES,
                    "max_events": diagnostics.MAX_EVENTS}
    parser, request = export_options()
    args = parser.parse_args(request + ["--checkpoint", "/artifacts/pages", "--diagnostics",
                                       "/artifacts/report.json", "--operation-id", "f" * 32])
    assert args.diagnostics == Path("/artifacts/report.json") and args.operation_id == "f" * 32


@pytest.mark.parametrize("option,value", [
    ("--checkpoint", "/artifacts/pages"), ("--timeout-seconds", "60"), ("--resume-sha256", "e" * 64),
    ("--diagnostics", "/artifacts/report.json"), ("--operation-id", "b" * 32),
])
def test_no_ambiguous_resume_options(option, value):
    parser, request = export_options()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(request + [option, value, option, value])
    assert exc.value.code == 2
