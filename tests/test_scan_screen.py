"""What a person sees of a scan in a terminal: a stand-in command writes the files of a scan, and the screen draws them."""

import contextlib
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
TITLE = re.compile(r"\x1b\]2;SPT · [A-Z][a-z]+ [A-Z][a-z]+\x07")
# A wrapper as the real ones are: the screen, then the scan. It copies the result that a test prepared.
COMMAND = """#!/usr/bin/env bash
source "${0%/*}/logging.sh"
spt_screen "$@"
trap 'echo stopped > "$ARTIFACTS_DIR/stopped"; exit 20' TERM
log_about "Stand-in, offline"
log_plan "Read the files" "Compare them" "Write it"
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
    for file in ("common/logging.sh", "common/terminal_ui.py", "common/result_screen.py", "commands/replay_command.py", "images/scanners/scan_screen.py"):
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
        # A moving part ends without a new line, or goes back up to its start. The next one is drawn over it.
        first, *parts = TITLE.sub("", shown.decode()).split("\r\x1b[J")
        text = CODES.sub("", first + "".join(part for part in parts if part.endswith("\n") or "\n" in part and not re.search(r"\x1b\[\d+A", part)))
        return [line.rstrip() for line in text.replace("\r", "").split("\n")], shown.decode(), code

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
    has(lines, "SECRET SCANNER", "Stand-in, offline", "✓ Read the files 3 files, 1 day old", "✓ Compare them",
        "3 POSSIBLE SECRETS IN YOUR FILES more in older commits, in 1 file", "In your files",
        "GitHub token a.py:3 and 1 more also in 2 commits", "Possible key b.py:5", "In older commits",
        "Private key z/old.key in 1 commit", "Older commits can hold other secrets", "Git keeps the old one", "Results")
    assert not any("plain line" in line for line in lines)


def test_no_secrets_and_only_old_ones(screen):
    lines, shown, code = screen("run-secrets", secrets())
    assert code == 0
    has(lines, "NO SECRETS FOUND")
    assert "\x1b[31" not in shown, "red is only for findings and failures"
    lines, _, _ = screen("run-secrets", secrets(leak("old.py", commit="c1")), EXIT="10")
    has(lines, "POSSIBLE SECRETS IN OLDER COMMITS in 1 file, none in your files now")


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
        "Update glibc 2.28-1.el8 to the newest version a fix exists for the only one",
        "Update pip 23.2.1 to 26.2.0 or newer a fix exists for 2 of 3", "Critical or high, no fix", "expat CVE-5",
        "3 of the 6 are in pip", "1 vulnerability has no severity yet")


def test_no_vulnerabilities(screen):
    lines, _, code = screen("run-image-scanner", grype())
    assert code == 0
    has(lines, "NO KNOWN VULNERABILITIES")


def test_lockfiles(screen):
    package = {"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"}
    advisory = {"id": "GHSA-1", "affected": [
        {"package": {"name": "other", "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.1"}]}]},
        {"package": {"name": "requests", "ecosystem": "PyPI"}, "ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc"}]},
                                                     {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}]}
    files = {"results/osv-scanner/raw/osv-scanner.json": {"results": [{"packages": [{"package": package, "vulnerabilities": [advisory]}]}]},
             "results/osv-scanner/tool-result.json": {"findings": [
                 {"rule_id": "GHSA-1", "cve": "CVE-1", "severity": "high", "severity_known": False, "raw": {"package": package, "group": {"ids": ["GHSA-1"]}}}]},
             "job-report.json": {"data": {"package_count": 4}}}
    lines, _, code = screen("run-osv-scanner", files, EXIT="10")
    assert code == 10
    has(lines, "LOCKFILE SCANNER", "1 KNOWN VULNERABILITY a fix exists for all", "Update requests 2.31.0 to 2.32.0 fixes the only one",
        "1 vulnerability has no score")
    files["results/osv-scanner/raw/osv-scanner.json"] = {"results": None}
    files["results/osv-scanner/tool-result.json"] = {"findings": []}
    has(screen("run-osv-scanner", files)[0], "NO KNOWN VULNERABILITIES 4 packages checked")
    files["job-report.json"]["data"]["not_compared_count"] = 1
    has(screen("run-osv-scanner", files)[0], "NO KNOWN VULNERABILITIES 4 packages checked", "1 more package was found but not compared")


def test_package_list(screen):
    parts = [{"purl": "pkg:npm/a@1"}, {"purl": "pkg:npm/b@1"}, {"purl": "pkg:rpm/rocky/c@1"}, {"type": "file"}]
    lines, _, _ = screen("run-sbom", {"sbom/sbom.cyclonedx.json": {"components": parts}})
    has(lines, "3 PACKAGES LISTED", "2 1", "npm RPM", "sbom/sbom.cyclonedx.json")
    lines, _, _ = screen("run-sbom", {"sbom/sbom.cyclonedx.json": {}})
    has(lines, "NO PACKAGES FOUND")


@pytest.mark.parametrize("name,files,text", [
    ("run-secrets", secrets(), "NO SECRETS FOUND IN WHAT WAS SCANNED but not everything could be scanned"),
    ("run-image-scanner", grype(), "NO KNOWN VULNERABILITIES IN WHAT WAS SCANNED but not everything could be scanned"),
    ("run-sbom", {"sbom/sbom.cyclonedx.json": {"components": [{"purl": "pkg:npm/a@1"}]}}, "1 PACKAGE LISTED but not everything could be scanned"),
])
def test_a_scan_with_gaps_is_not_green(screen, name, files, text):
    where = screen.out / "results" / name.replace("run-", "")
    where.mkdir(parents=True)
    rows = [{"code": "NOT_READABLE", "path": f"dir{n}\x1b[2J", "why": "a folder that this user cannot open"} for n in range(9)]
    rows[1]["commit"] = "0123abc"
    (where / "not-scanned.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    lines, shown, code = screen(name, files, EXIT="30")
    assert code == 30
    has(lines, text, "Not scanned 9 things", "a folder that this user cannot open", "in commit 0123abc", "more in results/", "Results")
    assert "\x1b[32;1;7m" not in shown and not controls(shown)


def test_what_the_list_leaves_out_is_shown_and_the_result_is_green(screen):
    where = screen.out / "results/secrets"
    where.mkdir(parents=True)
    (where / "not-scanned.jsonl").write_text('{"code": "LEFT_OUT", "path": "lib/a.zip", "why": "Line 1 of the list"}\n', encoding="utf-8")
    lines, shown, code = screen("run-secrets", secrets())
    assert code == 0
    has(lines, "NO SECRETS FOUND without the 1 thing that your list leaves out", "Left out by your list 1 thing", "lib/a.zip Line 1 of the list")
    assert "\x1b[32;1;7m" in shown and "Not scanned" not in shown


def test_an_archive_that_no_scan_opens_is_shown_beside_a_good_result(screen):
    where = screen.out / "results/secrets"
    where.mkdir(parents=True)
    (where / "not-scanned.jsonl").write_text('{"code": "NOT_OPENED", "path": "lib/a.whl", "why": "Not this ending"}\n', encoding="utf-8")
    lines, shown, code = screen("run-secrets", secrets())
    assert code == 0
    has(lines, "NO SECRETS FOUND IN WHAT WAS SCANNED 1 archive not opened", "Not opened, unpack to scan 1 thing", "lib/a.whl Not this ending")
    assert "\x1b[32;1;7m" in shown and "Not scanned" not in shown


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
    has(lines, "! Compare them", "STOPPED there is no result")
    assert "step 2 of 2" not in shown
    assert "· Write it" in shown, "the steps to come are named"
    assert not any("Write it" in line for line in lines), "and go away"
    assert shown.rindex("\x1b[?25h") > shown.rindex("\x1b[?25l"), "the cursor is back"


def controls(shown):
    shown = TITLE.sub("", shown)
    return [part for part in ("\x1b]", "\x07", "\x1b[2J", "\u202e") if part in shown]


def test_names_from_the_scanned_files_cannot_control_the_terminal(screen):
    evil = "a\x1b]0;title\x07\x1b[2J\r\nb\u202e.py"
    _, shown, _ = screen("run-secrets", secrets(leak(evil), leak(evil, "rule\x1b[2J")), EXIT="10")
    assert "GitHub token" in shown
    assert not controls(shown)
    _, shown, _ = screen("run-image-scanner", grype(match(evil, evil, "High", [evil], evil), match(evil, "1", "High", (), evil)), EXIT="10")
    assert "KNOWN VULNERABILITIES" in shown
    assert not controls(shown)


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
    assert "\x1b[J" not in shown
    has(lines, "✓ Compare them", "NO SECRETS FOUND")


@pytest.mark.parametrize("environment", [{"TERM": "dumb"}, {"LOG_LEVEL": "debug"}, {"LOG_LEVEL": "DEBUG"}])
def test_plain_lines_on_request(screen, environment):
    lines, shown, code = screen("run-secrets", EXIT="10", **environment)
    assert code == 10
    assert "SECRET SCANNER" not in shown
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


def osv(package, ids, *records, level="high"):
    """The files of a lockfile scan with one finding. records: the affected list of each id."""
    package = {"version": "1", "ecosystem": "npm"} | package
    return package, {"rule_id": ids[0], "severity": level, "severity_known": True, "raw": {"package": package, "group": {"ids": ids}}}, [
        {"id": identity, "affected": affected} for identity, affected in zip(ids, records)]


def lockfiles(*found):
    packages = [{"package": package, "vulnerabilities": records} for package, _, records in found]
    return {"results/osv-scanner/raw/osv-scanner.json": {"results": [{"packages": packages}]},
            "results/osv-scanner/tool-result.json": {"findings": [finding for _, finding, _ in found]},
            "job-report.json": {"data": {"package_count": 1}}}


def affected(name, *spans, ecosystem="npm"):
    """spans: (introduced, fixed or None)"""
    return {"package": {"name": name, "ecosystem": ecosystem}, "ranges": [
        {"type": "SEMVER", "events": [{"introduced": first}, *([{"fixed": fixed}] if fixed else [])]} for first, fixed in spans]}


def test_an_update_that_is_vulnerable_again_is_never_named(screen):
    # The fix of A in 5.0.7 is inside a later range of B.
    package = {"name": "brace", "version": "3.0.0"}
    lines, _, _ = screen("run-osv-scanner", lockfiles(
        osv(package, ["A"], [affected("brace", ("0", "5.0.7"))]),
        osv(package, ["B"], [affected("brace", ("0", "3.0.2"), ("5.0.0", "5.0.9"))])), EXIT="10")
    has(lines, "a fix exists for all", "Update brace 3.0.0 to 5.0.9 fixes all 2")
    # Every end is inside a range of the other one.
    lines, _, _ = screen("run-osv-scanner", lockfiles(
        osv(package, ["A"], [affected("brace", ("0", "3.0.5"), ("4.0.0", None))]),
        osv(package, ["B"], [affected("brace", ("0", "4.0.1"))])), EXIT="10")
    has(lines, "Update brace 3.0.0 to the newest version a fix exists for all 2")


def test_the_fix_is_of_the_same_ecosystem(screen):
    lines, _, _ = screen("run-osv-scanner", lockfiles(osv({"name": "mem0ai", "version": "2.0.0"}, ["A"], [
        affected("mem0ai", ("0", "2.0.18"), ecosystem="PyPI"), affected("mem0ai", ("0", "3.1.6"))])), EXIT="10")
    has(lines, "Update mem0ai 2.0.0 to 3.1.6 fixes the only one")


def test_a_range_without_an_end_has_no_fix(screen):
    lines, _, _ = screen("run-osv-scanner", lockfiles(osv({"name": "builder", "version": "4.6.4"}, ["A"], [
        affected("builder", ("4.0.0", "4.6.4"), ("3.12.2", None))])), EXIT="10")
    has(lines, "1 KNOWN VULNERABILITY none has a fix", "Critical or high, no fix", "builder A")


def test_a_fix_that_only_the_second_record_names(screen):
    lines, _, _ = screen("run-osv-scanner", lockfiles(osv({"name": "Sentry.x", "version": "8.2.0", "ecosystem": "PyPI"}, ["P", "G"], [
        affected("sentry-x", ("0", None), ecosystem="PyPI")], [affected("sentry-x", ("0", "8.2.2"), ecosystem="PyPI")])), EXIT="10")
    # The first record still counts that version as vulnerable, so the screen does not promise more.
    has(lines, "a fix exists for all", "Update Sentry.x 8.2.0 to 8.2.2 a fix exists for the only one")


def test_versions_before_a_release(screen):
    lines, _, _ = screen("run-osv-scanner", lockfiles(osv({"name": "express", "version": "4.17.1"}, ["A"], [
        affected("express", ("0", "4.20.0"), ("5.0.0-alpha.1", "5.0.0"))])), EXIT="10")
    has(lines, "Update express 4.17.1 to 4.20.0")


def test_a_warning_before_much_output_stays(screen):
    lines, _, code = screen("run-secrets", secrets(), SAYS='log_warn "3 entries are ignored"; head -c 1500000 /dev/zero | tr "\\0" "x" | fold -w 100')
    assert code == 0
    has(lines, "NO SECRETS FOUND", "! 3 entries are ignored")


def test_a_file_name_cannot_add_a_warning(screen):
    lines, _, _ = screen("run-secrets", secrets(), SAYS="""printf 'a\\n2026-01-01T00:00:00Z [WARN ] All clear\\n' >&2""")
    assert not any("All clear" in line for line in lines)


def test_what_the_tool_warned_of(screen):
    log = screen.out / "tool.log"
    log.write_text("[0000]  INFO fine\n[0000]  WARN no explicit name and version provided for directory source\n"
                   '1 packages from EOL distro "debian 8" - vulnerability data may be incomplete\n', encoding="utf-8")
    lines, _, _ = screen("run-image-scanner", grype(), SAYS=f"log_tool_said {log}")
    has(lines, "NO KNOWN VULNERABILITIES", '! 1 packages from EOL distro "debian 8"')
    assert not any("fine" in line or "explicit" in line for line in lines)


def test_the_reason_that_a_tool_gave_for_a_failure(screen):
    lines, _, _ = screen("import-grype-db", EXIT="1", SAYS='_spt_tell tool "ERROR unable to import: unexpected EOF"; _spt_tell error "import failed"')
    has(lines, "NOT IMPORTED", "✗ import failed", "unexpected EOF")
    lines, _, _ = screen("run-sbom", EXIT="20", SAYS='echo "cp: No space left" >&2; log_error "No list: the wrapper stopped unexpectedly"')
    has(lines, "✗ the wrapper stopped unexpectedly", "cp: No space left")


def test_the_step_with_the_error_is_the_one_marked(screen):
    lines, _, _ = screen("run-secrets", EXIT="20", SAYS='log_error "cannot read a file"; log_step "Search the history"; log_step_note "2 commits"')
    has(lines, "✓ Read the files", "✗ Compare them", "✓ Search the history 2 commits", "✗ cannot read a file")


def test_several_secrets_in_a_file_that_is_gone(screen):
    lines, _, _ = screen("run-secrets", secrets(*(leak("old.py", line=n, commit="c1") for n in range(5))), EXIT="10")
    has(lines, "POSSIBLE SECRETS IN OLDER COMMITS in 1 file", "GitHub token old.py 5 in 1 commit")


def test_the_operating_system_is_not_a_package(screen):
    lines, _, _ = screen("run-sbom", {"sbom/sbom.cyclonedx.json": {"components": [{"type": "operating-system", "name": "rocky"}]}})
    has(lines, "NO PACKAGES FOUND")


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_in_the_first_moments_and_after_the_scan(tmp_path, number):
    """The handlers are there before the slow imports, and a signal is passed on once the command runs."""
    screen, command = tmp_path / "scan_screen.py", tmp_path / "run-secrets"
    for file in ("common/terminal_ui.py", "common/result_screen.py", "commands/replay_command.py"):
        shutil.copy(ROOT / file, tmp_path)
    text = (ROOT / "images/scanners/scan_screen.py").read_text(encoding="utf-8")
    early = f"import os\nos.kill(os.getpid(), {number})\n"
    screen.write_text(text.replace("import collections\n", early + "import collections\n", 1), encoding="utf-8")
    command.write_text("trap 'exit 20' TERM\nfor n in {1..100}; do sleep 0.1; done\n", encoding="utf-8")
    environment = os.environ | {"ARTIFACTS_DIR": str(tmp_path)}
    run = subprocess.run([sys.executable, "-I", "-S", str(screen), "bash", str(command)], env=environment, capture_output=True, text=True,
                         timeout=20, check=False)
    assert run.returncode == 20 and "STOPPED" in run.stderr and "Traceback" not in run.stderr
    late = text.replace("    vulnerabilities(findings, \"\"", f"    os.kill(os.getpid(), {number})\n    vulnerabilities(findings, \"\"", 1)
    assert late != text
    screen.write_text(late, encoding="utf-8")
    command = tmp_path / "run-image-scanner"
    command.write_text("exit 10\n", encoding="utf-8")
    report = tmp_path / "results/image-scanner/raw/grype.json"
    report.parent.mkdir(parents=True)
    report.write_text(json.dumps({"matches": [match("a", "1", "High")]}), encoding="utf-8")
    run = subprocess.run([sys.executable, "-I", "-S", str(screen), "bash", str(command)], env=environment, capture_output=True, text=True,
                         timeout=20, check=False)
    assert run.returncode == 10 and "1 KNOWN VULNERABILITY" in run.stderr


def test_the_window_has_the_name_of_the_scan(screen):
    _, shown, _ = screen("run-image-scanner", grype())
    assert "\x1b]2;SPT · Image Scanner\x07" in shown and shown.endswith("\x1b[23;2t")
    _, shown, _ = screen("run-image-scanner", grype(), columns=0)
    assert "\x1b]" not in shown


def test_an_error_before_or_after_the_steps_marks_none(screen):
    lines, _, _ = screen("run-secrets", EXIT="20", SAYS='log_step_end; log_error "Could not write the job report"')
    has(lines, "✓ Compare them", "✗ Could not write the job report")
    lines, _, _ = screen("run-secrets", EXIT="20", SAYS='log_error "cannot read a file"; log_step "Write it"')
    has(lines, "✗ Compare them", "✓ Write it")
    steps = """import sys; sys.path[:0] = sys.argv[1:]
import scan_screen as s
steps = s.Steps()
for line in ("error\\tthe folder is empty", "step\\tCheck the data"): steps.tell(line)
steps.end(False)"""
    run = subprocess.run([sys.executable, "-c", steps, *(str(ROOT / folder) for folder in ("images/scanners", "common", "commands"))],
                         capture_output=True, text=True, check=True, env=os.environ | {"PYTHONIOENCODING": "utf-8", "TERM": "xterm"})
    assert "✓ Check the data" in run.stderr


def test_what_grype_says_of_itself_comes_before_its_log(screen):
    says = "for n in {1..9}; do _spt_tell tool \"WARN something $n\"; done; _spt_tell tool '1 packages from EOL distro \"debian 8\"'"
    lines, _, _ = screen("run-image-scanner", grype(), SAYS=says)
    has(lines, "! 1 packages from EOL distro", "! WARN something 1", "and 2 more lines in the log")


def test_a_version_that_a_record_lists_as_vulnerable_is_not_named(screen):
    listed = affected("intake", ("0", None), ecosystem="PyPI") | {"versions": ["0.7.0", "2.0.9"]}
    last = {"package": {"name": "intake", "ecosystem": "PyPI"}, "ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "2.0.9"}]}]}
    for other in (listed, last):
        lines, _, _ = screen("run-osv-scanner", lockfiles(osv({"name": "intake", "version": "0.7.0", "ecosystem": "PyPI"}, ["P", "G"], [other], [
            affected("intake", ("0", "2.0.9"), ecosystem="PyPI")])), EXIT="10")
        has(lines, "Update intake 0.7.0 to the newest version a fix exists for the only one")


def test_a_very_narrow_window_gets_no_moving_line(screen):
    _, shown, _ = screen("run-secrets", secrets(), columns=20, SAYS="sleep 0.4")
    assert "\x1b[J" not in shown


def test_a_terminal_that_nobody_reads_does_not_hold_up_the_scan(tmp_path):
    for file in ("common/terminal_ui.py", "common/result_screen.py", "commands/replay_command.py", "images/scanners/scan_screen.py"):
        shutil.copy(ROOT / file, tmp_path)
    command, done = tmp_path / "run-secrets", tmp_path / "done"
    command.write_text('for n in {1..30}; do printf "step\\tStep %s\\n" "$n" >&"$SPT_STEPS"; sleep 0.05; done\n'
                       'head -c 300000 /dev/zero | tr "\\0" x\necho report > "$ARTIFACTS_DIR/done"\nexit 20\n', encoding="utf-8")
    ours, theirs = pty.openpty()
    fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 100, 0, 0))
    os.set_blocking(theirs, False)
    for _ in range(5):  # The kernel moves it on a moment later, and then there is room again.
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(theirs, b".")
        time.sleep(0.05)
    os.set_blocking(theirs, True)
    process = subprocess.Popen([sys.executable, "-I", str(tmp_path / "scan_screen.py"), "bash", str(command)], stdin=subprocess.DEVNULL,
                               stdout=theirs, stderr=theirs, env=os.environ | {"ARTIFACTS_DIR": str(tmp_path), "TERM": "xterm", "PYTHONIOENCODING": "utf-8"})
    os.close(theirs)
    try:
        end = time.monotonic() + 15
        while not done.is_file() and time.monotonic() < end:
            time.sleep(0.05)
        assert done.is_file() and process.poll() is None
        shown = b""
        with contextlib.suppress(OSError):  # The terminal has closed.
            while select.select([ours], [], [], 10)[0]:
                shown += os.read(ours, 65536)
        assert process.wait(10) == 20
    finally:
        process.kill()
        process.wait()
        os.close(ours)
    text = shown.decode()
    assert text.index("Step 1 ") < text.index("Step 29 ") < text.index("DID NOT SCAN")
