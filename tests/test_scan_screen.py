"""What a person sees of a scan in a terminal: a stand-in command writes the files of a scan, and the screen draws them."""

import json
import os
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

if sys.platform != "linux":
    pytest.skip("the images run on Linux", allow_module_level=True)
import fcntl
import pty
import termios

ROOT = Path(__file__).resolve().parents[1]
CODES = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# A wrapper as the real ones are: the screen, then the scan. It copies the result that a test prepared.
COMMAND = """#!/usr/bin/env bash
source "${0%/*}/logging.sh"
spt_screen "$@"
trap 'echo stopped > "$ARTIFACTS_DIR/stopped"; exit 20' TERM
log_about "Stand-in, offline"
log_step "Read the files"
log_step_note "3 files, 1 days old"
log_info "plain line"
log_step "Compare them"
if [[ -n ${SLOW:-} ]]; then for (( i = 1; i < 200; i++ )); do log_step_note "step 2 of 2: $i of 200 files"; sleep 0.1; done; fi
eval "${SAYS:-}"
exit "${EXIT:-0}"
"""


@pytest.fixture
def screen(tmp_path):
    lib, out = tmp_path / "lib", tmp_path / "out"
    lib.mkdir()
    out.mkdir()
    for file in ("common/logging.sh", "common/terminal_ui.py", "commands/replay_command.py", "images/scanners/scan_screen.py"):
        shutil.copy(ROOT / file, lib)

    def run(name, files=(), columns=100, stop_after=None, terminal=True, **environment):
        """Return the lines that stay on the screen, all that was printed, and the exit code."""
        for path, content in dict(files).items():
            (out / path).parent.mkdir(parents=True, exist_ok=True)
            (out / path).write_text(json.dumps(content), encoding="utf-8")
        (lib / name).write_text(COMMAND, encoding="utf-8")
        kept = {key: value for key, value in os.environ.items() if key not in ("NO_COLOR", "COLUMNS", "LINES", "LOG_LEVEL", "SPT_STEPS")}
        environment = kept | {"TERM": "xterm-256color", "PYTHONIOENCODING": "utf-8", "ARTIFACTS_DIR": str(out),
                              "TARGET_REPO": "/workspace"} | environment
        ours, theirs = pty.openpty() if terminal else os.pipe()
        if terminal:
            fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", 40 if columns else 0, columns, 0, 0))
        process = subprocess.Popen(["bash", str(lib / name)], stdin=subprocess.DEVNULL, stdout=theirs, stderr=theirs, env=environment)
        os.close(theirs)
        shown, end = b"", time.monotonic() + 30
        try:
            while time.monotonic() < end:
                if select.select([ours], [], [], 0.5)[0]:
                    try:
                        data = os.read(ours, 65536)
                    except OSError:  # The terminal has closed.
                        break
                    if not data:
                        break
                    shown += data
                if stop_after and stop_after.encode() in shown:
                    process.send_signal(signal.SIGINT)
                    stop_after = None
            code = process.wait(10)
        finally:
            process.kill()
            process.wait()
            os.close(ours)
        text = CODES.sub("", shown.decode())
        # A line that was drawn again shows only what came after the last return to its start.
        return [line.rstrip("\r").rpartition("\r")[2].rstrip() for line in text.split("\n")], shown.decode(), code

    run.out = out
    return run


def leak(path, rule="github-pat", line=1, commit=""):
    return {"File": path, "RuleID": rule, "StartLine": line, "Commit": commit, "Secret": "REDACTED"}


def secrets(*found):
    return {"results/secrets/raw/gitleaks.json": found}


def match(name, version, severity, fixes=(), identity="CVE-1"):
    return {"vulnerability": {"id": identity, "severity": severity,
                              "fix": {"state": "fixed" if fixes else "not-fixed", "versions": list(fixes)}},
            "artifact": {"name": name, "version": version}}


def grype(*matches):
    return {"results/image-scanner/raw/grype.json": {"matches": matches}}


def has(lines, *wanted):
    """These texts are on lines of their own order. Spaces between the words don't count."""
    rest = iter([" ".join(line.split()) for line in lines])
    for text in wanted:
        assert any(text in line for line in rest), f"{text!r} is not here, or not in this order:\n" + "\n".join(lines)


def test_secrets_now_and_in_older_commits(screen):
    lines, _, code = screen("run-secrets", secrets(
        leak("a.py", line=7), leak("a.py", line=3), leak("a.py", commit="c1"), leak("a.py", commit="c2"),
        leak("z/old.key", "private-key", commit="c1"), leak("b.py", "generic-api-key", 5)), EXIT="10")
    assert code == 10
    has(lines, "SECRET SCAN", "Stand-in, offline", "✓ Read the files 3 files, 1 day old", "✓ Compare them",
        "3 POSSIBLE SECRETS IN YOUR FILES 1 more in older commits", "In your files",
        "GitHub token a.py:3 and 1 line more also in 2 commits", "Possible key b.py:5", "In older commits",
        "Private key z/old.key in 1 commit", "Git keeps the old one", "Results")
    assert not any("plain line" in line for line in lines)


def test_no_secrets_and_only_old_ones(screen):
    lines, shown, code = screen("run-secrets", secrets())
    assert code == 0
    has(lines, "NO SECRETS FOUND")
    assert "\x1b[31" not in shown, "red is only for findings and failures"
    lines, _, _ = screen("run-secrets", secrets(leak("old.py", commit="c1")), EXIT="10")
    has(lines, "1 POSSIBLE SECRET IN OLDER COMMITS none in your files now")


def test_no_advice_about_git_without_a_history(screen):
    lines, _, _ = screen("run-secrets", secrets(leak("a.py")), EXIT="10")
    assert not any("Git keeps" in line for line in lines)


def test_vulnerabilities_with_the_update_that_closes_them(screen):
    lines, _, code = screen("run-image-scanner", grype(
        match("pip", "23.2.1", "High", ["26.2.0"], "CVE-1"), match("pip", "23.2.1", "Medium", ["23.3", "9.0"], "CVE-2"),
        match("pip", "23.2.1", "Low", (), "CVE-3"), match("glibc", "2.28-1.el8", "Critical", ["0:2.28-9.el8"], "CVE-4"),
        match("expat", "2.2.5", "High", (), "CVE-5"), match("zlib", "1", "Unknown", (), "CVE-6")), EXIT="10")
    assert code == 10
    has(lines, "6 KNOWN VULNERABILITIES 3 have a fix", "Critical 1 1", "High 2 1", "Medium 1 1", "Low or less 2 ·", "Fix now",
        # Only plain numbers are compared. An RPM version has an order of its own.
        "Update glibc 2.28-1.el8 to the newest version fixes its only one",
        "Update pip 23.2.1 to 26.2.0 fixes 2 of its 3", "Critical or high, no fix yet", "expat CVE-5",
        "3 of the 6 are in pip", "1 vulnerability has no severity yet")


def test_no_vulnerabilities(screen):
    lines, _, code = screen("run-image-scanner", grype())
    assert code == 0
    has(lines, "NO KNOWN VULNERABILITIES")


def test_lockfiles(screen):
    package = {"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"}
    advisory = {"id": "GHSA-1", "affected": [
        {"package": {"name": "other"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.31.1"}]}]},
        {"package": {"name": "requests"}, "ranges": [{"type": "GIT", "events": [{"fixed": "abc"}]},
                                                     {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}]}
    files = {"results/osv-scanner/raw/osv-scanner.json": {"results": [{"packages": [{"package": package, "vulnerabilities": [advisory]}]}]},
             "results/osv-scanner/tool-result.json": {"findings": [
                 {"rule_id": "GHSA-1", "cve": "CVE-1", "severity": "high", "severity_known": False, "raw": {"package": package}}]},
             "job-report.json": {"package_count": 4}}
    lines, _, code = screen("run-osv-scanner", files, EXIT="10")
    assert code == 10
    has(lines, "LOCKFILE SCAN", "1 KNOWN VULNERABILITY a fix exists for all", "Update requests 2.31.0 to 2.32.0 fixes its only one",
        "1 vulnerability has no score")
    files["results/osv-scanner/raw/osv-scanner.json"] = {"results": None}
    files["results/osv-scanner/tool-result.json"] = {"findings": []}
    has(screen("run-osv-scanner", files)[0], "NO KNOWN VULNERABILITIES 4 packages checked")


def test_package_list(screen):
    parts = [{"purl": "pkg:npm/a@1"}, {"purl": "pkg:npm/b@1"}, {"purl": "pkg:rpm/rocky/c@1"}, {"type": "file"}]
    lines, _, _ = screen("run-sbom", {"sbom/sbom.cyclonedx.json": {"components": parts}})
    has(lines, "3 PACKAGES LISTED", "2 1", "npm RPM", "sbom/sbom.cyclonedx.json")
    lines, _, _ = screen("run-sbom", {"sbom/sbom.cyclonedx.json": {}})
    has(lines, "NO PACKAGES FOUND")


def test_a_failure_says_why_and_never_looks_clean(screen):
    lines, _, code = screen("run-secrets", EXIT="20", SAYS='log_warn "a warning"; log_error "Did not scan: the folder is empty"')
    assert code == 20
    has(lines, "✗ Compare them", "DID NOT SCAN there is no result", "✗ the folder is empty", "! a warning")
    lines, _, code = screen("run-secrets", EXIT="3", SAYS="echo 'run-secrets: strange end' >&2")
    assert code == 3
    has(lines, "DID NOT SCAN", "✗ strange end")


def test_a_result_that_cannot_be_drawn_shows_the_words_of_the_scan(screen):
    lines, _, code = screen("run-secrets", EXIT="10", SAYS='log_info "Secrets found: 1"')
    assert code == 10
    has(lines, "This screen could not show the result (FileNotFoundError)", "Secrets found: 1")


def test_ctrl_c_reaches_the_scan(screen):
    lines, shown, code = screen("run-secrets", SLOW="1", stop_after="of 200 files")
    assert code == 20
    assert (screen.out / "stopped").exists()
    has(lines, "✗ Compare them", "STOPPED there is no result")
    assert "step 2 of 2" not in shown
    assert shown.rindex("\x1b[?25h") > shown.rindex("\x1b[?25l"), "the cursor is back"


def test_names_from_the_scanned_files_cannot_control_the_terminal(screen):
    evil = "a\x1b]0;title\x07\x1b[2J\r\nb\u202e.py"
    _, shown, _ = screen("run-secrets", secrets(leak(evil), leak(evil, "rule\x1b[2J")), EXIT="10")
    assert "GitHub token" in shown
    assert not {"\x1b]", "\x07", "\x1b[2J", "\u202e"} & {part for part in ("\x1b]", "\x07", "\x1b[2J", "\u202e") if part in shown}
    _, shown, _ = screen("run-image-scanner", grype(match(evil, evil, "High", [evil], evil), match(evil, "1", "High", (), evil)), EXIT="10")
    assert "KNOWN VULNERABILITIES" in shown
    assert not [part for part in ("\x1b]", "\x07", "\x1b[2J", "\u202e") if part in shown]


@pytest.mark.parametrize("columns", [40, 60, 80, 200])
def test_nothing_is_wider_than_the_terminal(screen, columns):
    long = "a/very/long/folder/name/" * 6
    found = [leak(f"{long}{n}.py", line=n) for n in range(1, 12)] + [leak(long + "old", "a-rule-with-a-long-name-of-its-own", commit="c")]
    for name, files in (("run-secrets", secrets(*found)),
                        ("run-image-scanner", grype(*(match(f"package-with-a-long-name-{n}", "1.2.3", "High", ["1.2.4"][:n % 2], f"CVE-2026-{n}")
                                                      for n in range(30))))):
        lines, _, code = screen(name, files, columns=columns, EXIT="10")
        assert code == 10
        has(lines, "and 3 more" if name == "run-secrets" else "and 7 more packages to update")
        wide = [line for line in lines if len(line) >= columns and "Results" not in line]
        assert not wide, wide


def test_a_terminal_without_a_size_gets_no_moving_line(screen):
    # `docker run -t` into a file.
    lines, shown, _ = screen("run-secrets", secrets(), columns=0, SAYS="sleep 0.5")
    assert "\r\x1b[K" not in shown
    has(lines, "✓ Compare them", "NO SECRETS FOUND")


@pytest.mark.parametrize("environment", [{"TERM": "dumb"}, {"LOG_LEVEL": "debug"}])
def test_plain_lines_on_request(screen, environment):
    lines, shown, code = screen("run-secrets", EXIT="10", **environment)
    assert code == 10
    assert "SECRET SCAN" not in shown
    has(lines, "plain line")


def test_without_a_terminal_nothing_changes(screen):
    _, shown, code = screen("run-secrets", EXIT="10", terminal=False)
    assert code == 10
    assert re.fullmatch(r"\S+ \[INFO \] plain line\n", shown)


def test_no_color_and_ascii(screen):
    _, shown, _ = screen("run-secrets", secrets(leak("a.py")), EXIT="10", NO_COLOR="1")
    assert not re.search(r"\x1b\[[\d;]*m", shown)
    _, shown, _ = screen("run-secrets", secrets(leak("a.py")), EXIT="10", TERM="linux")
    assert shown.isascii()
