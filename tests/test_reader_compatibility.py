"""Old contracts and first opt-in reader declaration on Linux."""

import argparse
import json
import os
import re
import sys
from pathlib import Path

import pytest

from commands.ghidra_reader import __main__ as cli
from commands.ghidra_reader import build, checkpoint, responses, routes, runtime, service, snapshot
from scripts import reader_component as sender
from test_reader_snapshot import Listing, stage


def test_declaration_and_offline_discovery(monkeypatch, capsys):
    expected = json.loads((sender.ROOT / sender.DECLARATION).read_bytes())
    assert sender.DECLARATION in build.SOURCES
    assert expected["schema"] == "spt.reader-compatibility/1" and expected["component"] == sender.COMPONENT
    # No integer-to-SemVer conversion, previous release or implicit promotion.
    assert expected["previous"] is None and expected["change"] == "initial"
    assert re.fullmatch(r"0\.1\.0-dev\.[1-9][0-9]*", expected["candidate"])
    assert expected["legacy_impact"] == "additive" and "opt in" in expected["reason"]
    assert expected["platform"] == "linux/amd64"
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
    assert info["tool_result"] == responses.response("repositories")["schema"] == "spt.tool-result/1"
    monkeypatch.setattr(runtime, "build_id", lambda: "b" * 64)
    selected, spool = stage(Listing(21))
    target = tmp_path / "snapshot"
    snapshot.publish(target, selected, spool)
    manifest = json.loads((target / "spt-export.json").read_bytes())
    assert manifest["contract"] == info["export"] == "spt.export/1-draft"
    assert manifest["profile"] == info["listing"] == "ghidra.listed-functions.v1"
    assert manifest["producer"] == {"id": "ghidra-reader", "version": "1.0.0+" + "b" * 64}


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
    args = parser.parse_args(request + ["--checkpoint", "/artifacts/pages", "--timeout-seconds", "31"])
    assert args.checkpoint == Path("/artifacts/pages") and args.timeout_seconds == 31


@pytest.mark.parametrize("option,value", [
    ("--checkpoint", "/artifacts/pages"), ("--timeout-seconds", "60"), ("--resume-sha256", "e" * 64),
])
def test_no_ambiguous_resume_options(option, value):
    parser, request = export_options()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(request + [option, value, option, value])
    assert exc.value.code == 2
