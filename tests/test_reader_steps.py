"""The names of the steps of a Ghidra run are true, and the screen, heartbeat.json and the guide say the same."""

import json
import re
import time
from pathlib import Path

import pytest

from commands.ghidra_reader import runtime, steps, verbose_export  # isort: skip

ROOT = Path(__file__).resolve().parents[1]
READER = ROOT / "commands/ghidra_reader"
GUIDE = ROOT / "docs/tasks/ghidra-verbose-export.md"
# The names that a site of 2.0 can know. They never change.
NAMES = {"import", "again", "analyze", "room", "open", "switches", "save", "connect", "copy", "list", "records", "close", "check",
         "global_access", "pointer_access", "verdict", "sqlite", "script", "duplicate", "added", "take", "unpack"}
PROGRESS = {"done": {"string": 10, "function": 159}, "totals": {"string": 10, "function": 425}, "finished": {"string": 10, "function": 424},
            "kind": "function", "slow": [], "current": None}
SLOW = {"id": "function:001000", "name": "parse_all", "elapsed_ms": 34_000, "limit_ms": 120_000, "doing": "decompile", "tries": 1, "try": "first",
        "try_elapsed_ms": 33_000, "try_limit_ms": 119_000, "bytes": 101_923}


def sent() -> set[str]:
    """Every step that the code can send."""
    found = set()
    for path in [*READER.glob("*.java"), *READER.glob("*.py")]:
        text = path.read_text(encoding="utf-8")
        found |= set(re.findall(r'\bstep\("(\w+)"|\btell\(step, "(\w+)"|\\?"step\\?"\s*:\s*\\?"(\w+)\\?"', text))
    return {name for names in found for name in names if name} | set(verbose_export.FIRST.values()) | {"close", "global_access", "pointer_access"}


def test_every_step_that_the_code_sends_is_in_the_table():
    assert sent() == set(steps.names()) == NAMES


def test_the_guide_has_the_table():
    table = GUIDE.read_text(encoding="utf-8").partition("| `name` | On the screen | `text` begins with |\n")[2].partition("\n\n")[0]
    rows = re.findall(r"^\| `(\w+)`(, (?:functions|other kinds))? \| (.*?) \| (.*?) \|$", table, re.MULTILINE)
    told = {name + (":function" if which == ", functions" else ""): (screen, text) for name, which, screen, text in rows}
    assert told == {key: (row.screen or "the step before it", row.text) for key, row in steps.STEPS.items()}


def test_no_two_kinds_of_work_share_a_name():
    for row in ("screen", "text"):
        shared = {}
        for key, step in steps.STEPS.items():
            if getattr(step, row):
                shared.setdefault(getattr(step, row), []).append(key)
        # These three are one piece of work: a copy, what is added to it, and the switches in it.
        assert [keys for keys in shared.values() if len(keys) > 1] == ([["duplicate", "added", "switches"]] if row == "screen" else [])


def test_save_and_write_mean_only_that():
    for key, step in steps.STEPS.items():
        for words in (step.screen or "", step.text):
            if re.match(r"(?i)(ghidra )?(sav|writ)", words):
                assert key in ("save", "records", "sqlite")
    assert "ecompil" in steps.STEPS["records:function"].screen and "ecompil" in steps.STEPS["records:function"].text


@pytest.mark.parametrize("name, told", [
    ("Stack", "analysis step Stack (40%)"), ("Decompiler Switch Analysis", "analysis step Decompiler Switch Analysis (40%)"),
    ("Call Convention ID", "analysis step Call Convention ID, which decompiles functions (40%)"),
    ("Variadic Function Signature Override - One Time", "analysis step Variadic Function Signature Override - One Time, which decompiles functions (40%)")])
def test_a_step_of_the_analysis_that_decompiles_says_so(name, told):
    step = verbose_export.Watch(None)._step("analysis", None, {"step": "analyze", "detail": name, "done": 4, "total": 10})
    assert step["text"] == told and step["detail"] == name


def step_of(progress, watch=None):
    return (watch or verbose_export.Watch(None))._step("export", progress, None)


def test_functions_that_are_done_are_counted_and_the_saved_ones_apart():
    step = step_of(PROGRESS)
    assert (step["name"], step["detail"], step["done"], step["total"], step["percent"], step["saved"]) == ("records", "function", 424, 425, 99, 159)
    assert step["text"] == "decompiling the functions: 424 of 425 done (99%), 159 saved"
    strings = {**PROGRESS, "kind": "string", "finished": {"string": 9}, "done": {"string": 9, "function": 0}}
    assert step_of(strings)["text"] == "saving memory, types, strings and globals: 9 of 10 strings (90%)"
    # A script of 2.0 has no such count.
    old = {key: value for key, value in PROGRESS.items() if key not in ("finished", "slow")}
    assert (step_of(old)["done"], step_of(old)["saved"], step_of(old)["slow"]) == (159, 159, [])


def test_the_run_closes_only_when_all_is_saved():
    assert step_of({**PROGRESS, "kind": None})["name"] == "records"
    assert step_of({**PROGRESS, "kind": None, "done": PROGRESS["totals"]})["name"] == "close"


@pytest.mark.parametrize("change, text", [
    ({}, "parse_all (99.5 KiB) for 0:34: Ghidra decompiles it, first try. SPT gives up at 2:00"),
    ({"doing": "memory", "tries": 1}, "parse_all (99.5 KiB) for 0:34: SPT looks for the memory that it uses. SPT gives up at 2:00"),
    ({"doing": "read", "tries": 0, "try": None}, "parse_all (99.5 KiB) for 0:34: SPT reads its instructions. SPT gives up at 2:00"),
    ({"tries": 2, "try": "larger_limits"},
     "parse_all (99.5 KiB) for 0:34: Ghidra decompiles it, try 2, with larger limits, because the result was too large. SPT gives up at 2:00"),
    ({"elapsed_ms": 121_000}, "parse_all (99.5 KiB) for 2:01: Its time is over, and SPT ends the work on it"),
    ({"name": None, "bytes": 90}, "function:001000 (90 bytes) for 0:34: Ghidra decompiles it, first try. SPT gives up at 2:00"),
    ({"name": "evil\x1b[31m", "bytes": None}, "evil\\u{1b}[31m for 0:34: Ghidra decompiles it, first try. SPT gives up at 2:00"),
    ({"tries": 3, "try": "of_later"}, "parse_all (99.5 KiB) for 0:34: Ghidra decompiles it, try 3. SPT gives up at 2:00")])
def test_a_slow_function_says_what_is_done_for_it(change, text):
    step = step_of({**PROGRESS, "slow": [SLOW | change]})
    assert step["slow"][0]["text"] == text and step["text"].endswith(", " + text)
    assert {**SLOW, **change, "text": text} == step["slow"][0]


def test_every_kind_of_try_and_of_work_in_the_script_has_its_words():
    java = (READER / "SptVerboseExport.java").read_text(encoding="utf-8")
    tries = set(re.findall(r'(?:stage\.decompile|\bsecond)\("(\w+)"', java))
    work = set(re.findall(r'\bdoes\("(\w+)"\)', java)) | {"read", "decompile"}
    assert tries and tries <= set(steps.TRIES) and work == set(steps.WORK)
    # Each call of the decompiler is told, so none is outside of these.
    assert len(re.findall(r"\.decompileFunction\(", java)) == 1


def test_a_slow_function_is_in_the_file_within_two_seconds(tmp_path, monkeypatch):
    """Also with the long interval of a run without a terminal, and without more lines on stderr."""
    watch = verbose_export.Watch(tmp_path)
    said = []
    monkeypatch.setattr(verbose_export.os, "write", lambda _stream, text: said.append(text))
    place = tmp_path / ".progress.json"
    place.write_text(json.dumps(PROGRESS))
    watch.beat("export")
    heartbeat = tmp_path / "heartbeat.json"
    watch.look("export")
    first = heartbeat.read_bytes()
    watch.look("export")
    assert heartbeat.read_bytes() == first       # Nothing new, so nothing is written.
    for change in ({}, {"try": "no_types", "tries": 2}, {"doing": "memory"}):
        place.write_text(json.dumps({**PROGRESS, "slow": [SLOW | change]}))
        watch.look("export")
        told = json.loads(heartbeat.read_bytes())["data"]["progress"]["slow"]
        assert [{key: value for key, value in item.items() if key != "text"} for item in told] == [SLOW | change]
    place.write_text(json.dumps(PROGRESS))
    watch.look("export")
    assert json.loads(heartbeat.read_bytes())["data"]["progress"]["slow"] == []
    assert len(said) == 1


def test_ghidras_run_is_looked_at_every_second(tmp_path, monkeypatch):
    looks, beats = [], []
    watch = verbose_export.Watch(None)
    monkeypatch.setattr(watch, "look", lambda phase: looks.append(time.monotonic()))
    monkeypatch.setattr(watch, "beat", lambda phase: beats.append(time.monotonic()))
    verbose_export._run_ghidra(["sleep", "3.5"], None, tmp_path, tmp_path / "log", watch=watch, phase="export", heartbeat_seconds=3)
    assert len(looks) >= 2 and len(beats) == 1
    looks.clear()
    verbose_export._run_ghidra(["sleep", "2.5"], None, tmp_path, tmp_path / "log", watch=watch, phase="analysis", heartbeat_seconds=30)
    assert looks == []


def test_the_facts_of_a_saved_program_are_read_once_ghidra_has_written_its_file(tmp_path, monkeypatch, capfd):
    watch = verbose_export.Watch(tmp_path)
    original = watch.original = tmp_path / "original"
    assert watch.beat("export")["facts"] is None
    original.write_bytes(b"\x7fELF")
    watch.look("export")
    assert watch.facts["format"] == "ELF" and not original.exists() and watch.original is None
    watch.beat("export")
    assert json.loads((tmp_path / "heartbeat.json").read_bytes())["data"]["facts"] == watch.facts


@pytest.mark.parametrize("text, told", [("2.1.2\n", "2.1.2"), ("2.1.2-rc.1\n", "2.1.2-rc.1"), ("latest\n", "build " + "a" * 12), ("\n", "build " + "a" * 12), (None, "build " + "a" * 12)])
def test_an_image_says_which_spt_it_belongs_to(tmp_path, monkeypatch, text, told):
    monkeypatch.setattr(runtime.profile, "ROOT", tmp_path)
    monkeypatch.setattr(runtime, "build_id", lambda: "a" * 64)
    if text:
        (tmp_path / "spt-version").write_text(text)
    assert runtime.spt_version() == told
