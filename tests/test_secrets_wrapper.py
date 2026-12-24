"""Run the secrets wrapper with a stand-in scanner, without a container daemon."""

import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from scripts import check_smoke_job as smoke


ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("jq") or not shutil.which("git"),
    reason="uses the Linux image's bash, jq and git interface",
)

FAKE_GITLEAKS = r"""#!/bin/sh
if [ "$1" = version ]; then echo 8.30.1; exit 0; fi
printf '%s|%s\n' "$(pwd)" "$*" >> "$FAKE_LOG"
out=""; prev=""
for arg in "$@"; do [ "$prev" = --report-path ] && out=$arg; prev=$arg; done
report=$FAKE_REPORT
if [ "$1" = git ] && [ -n "${FAKE_REPORT_GIT:-}" ]; then report=$FAKE_REPORT_GIT; fi
case "$(pwd)" in
    */plain) report=${FAKE_REPORT_PLAIN:-[]}; FAKE_STDERR=; FAKE_RC=0; [ "$report" = '[]' ] || FAKE_RC=42 ;;
esac
[ "$report" = none ] || printf '%s' "$report" > "$out"
[ -z "${FAKE_NULS:-}" ] || printf '\000\000' >> "$out"
[ -z "${FAKE_STDERR:-}" ] || echo "$FAKE_STDERR" >&2
bytes=${FAKE_BYTES:-100}
if [ "$1" = git ] && [ -n "${FAKE_BYTES_GIT:-}" ]; then bytes=$FAKE_BYTES_GIT; fi
[ "$bytes" = none ] || echo "9:00PM INF scanned ~$bytes bytes ($bytes) in 1ms" >&2
exit "${FAKE_RC:-0}"
"""
HIT = '[{"File":"app.cfg","StartLine":3,"RuleID":"generic-api-key","Secret":"REDACTED","Commit":""}]'


@pytest.fixture
def scan(tmp_path, installed):
    fake = tmp_path / "fake-bin"
    fake.mkdir()
    (fake / "gitleaks").write_text(FAKE_GITLEAKS, encoding="utf-8")
    (fake / "gitleaks").chmod(0o700)
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    out = tmp_path / "out"
    calls = tmp_path / "calls.log"
    # The installed fixture stages the wrapper and its helpers in tmp_path/runtime.
    path = os.pathsep.join((str(fake), str(tmp_path / "runtime"), str(Path(sys.executable).parent), os.defpath))

    def run(cwd=None, **env):
        settings = {
            "PATH": path, "TARGET_REPO": str(target), "SECRETS_CONFIG": str(ROOT / "images/secrets/gitleaks.toml"),
            "FAKE_LOG": str(calls), "FAKE_RC": "0", "FAKE_REPORT": "[]",
        }
        settings.update(env)
        proc = installed("run-secrets", out, "secrets-test", check=False, **({"cwd": cwd} if cwd else {}), **settings)
        job = smoke.read(out / "job-report.json")
        assert job["exit_code"] == proc.returncode, proc.stderr
        lines = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
        calls.unlink(missing_ok=True)
        return proc, job, lines

    run.target, run.out = target, out
    return run


@pytest.mark.parametrize("env", [{"FAKE_REPORT": "\n"}, {"FAKE_NULS": "1"}])
def test_a_damaged_report_is_not_clean_with_rocky_jq(rocky_jq, scan, env):
    proc, job, _ = scan(**env)
    assert proc.returncode == 20 and "unreadable report" in job["reason"]


def test_clean_folder_scan_uses_the_pinned_options(scan):
    proc, job, calls = scan()
    assert proc.returncode == 0
    smoke.expect(job, status="success", finding_count=0, gitleaks_state="ran", gitleaks_dir_state="ran",
                 gitleaks_git_state="skipped", tools_requested="gitleaks", gitleaks_version="8.30.1")
    assert "reason" not in job and "trufflehog_state" not in job
    (call,) = calls
    cwd, args = call.split("|", 1)
    assert cwd == str(scan.target.resolve())
    for option in ("dir ", "--redact=100", "--ignore-gitleaks-allow", "--max-archive-depth 4",
                   "--config " + str(ROOT / "images/secrets/gitleaks.toml"), "--exit-code 42"):
        assert option in args
    assert args.endswith(" .")
    assert smoke.read(scan.out / "results/secrets/raw/gitleaks.json") == []


def test_findings_exit_10_and_keep_the_redacted_report(scan):
    proc, job, _ = scan(FAKE_RC="42", FAKE_REPORT=HIT)
    assert proc.returncode == 10
    smoke.expect(job, status="failure", finding_count=1, gitleaks_dir_findings=1)
    assert "app.cfg:3 generic-api-key" in (scan.out / "logs/secrets.log").read_text(encoding="utf-8")


@pytest.mark.parametrize("env,reason", [
    ({"FAKE_RC": "1"}, "failed with exit code 1"),
    ({"FAKE_RC": "2", "FAKE_REPORT": HIT}, "failed with exit code 2"),
    ({"FAKE_REPORT": "none"}, "wrote no report"),
    ({"FAKE_REPORT": "{}"}, "unreadable report"),
    ({"FAKE_RC": "42"}, "disagrees"),
    ({"FAKE_REPORT": HIT}, "disagrees"),
    ({"FAKE_STDERR": "9:05PM ERR [git] fatal: broken"}, "reported an error"),
    ({"SECRETS_CONFIG": "/nonexistent/gitleaks.toml"}, "config not readable"),
    ({"SECRETS_MAX_ARCHIVE_DEPTH": "deep"}, "SECRETS_MAX_ARCHIVE_DEPTH"),
    ({"FAKE_BYTES": "none"}, "did not report how much it scanned"),
    ({"FAKE_BYTES": "0"}, "nothing to scan"),
    ({"FAKE_STDERR": "9:23PM WRN skipping file: permission denied path=private.txt"}, "could not read 1 files"),
    ({"FAKE_STDERR": '9:34PM WRN skipping directory error="permission denied" path=private'}, "could not read 1 files"),
])
def test_scanner_problems_are_not_a_clean_result(scan, env, reason):
    proc, job, _ = scan(**env)
    assert proc.returncode == 20
    smoke.expect(job, status="error", gitleaks_state="error")
    assert reason in job["reason"]


@pytest.mark.parametrize("change,reason", [
    ("missing", "target folder not found"),
    ("empty", "nothing is mounted at|target folder is empty"),
    ("file", "not a folder"),
])
def test_target_problems_stop_before_scanning(scan, change, reason):
    for path in scan.target.iterdir():
        path.unlink()
    if change == "missing":
        scan.target.rmdir()
    elif change == "file":
        scan.target.rmdir()
        scan.target.write_text("x", encoding="utf-8")
    stale = scan.out / "results/secrets/raw/gitleaks.json"
    stale.parent.mkdir(parents=True)
    stale.write_text(HIT, encoding="utf-8")
    proc, job, calls = scan()
    assert proc.returncode == 20 and calls == [] and not stale.exists()
    smoke.expect(job, status="error", gitleaks_state="skipped", gitleaks_dir_state="skipped")
    assert re.search(reason, job["reason"]) and "finding_count" not in job


@pytest.mark.parametrize("tools,reason", [
    ("gitleak", "unknown tool in SECRETS_TOOLS: gitleak"),
    ("gitleaks,semgrep", "unknown tool in SECRETS_TOOLS: semgrep"),
    (" , ", "selects no tool"),
    # TruffleHog was removed from the image; the old default no longer scans.
    ("trufflehog", "unknown tool in SECRETS_TOOLS: trufflehog"),
    ("gitleaks,trufflehog", "unknown tool in SECRETS_TOOLS: trufflehog"),
])
def test_tool_names_are_checked_before_scanning(scan, tools, reason):
    proc, job, calls = scan(SECRETS_TOOLS=tools)
    assert proc.returncode == 20 and calls == []
    assert reason in job["reason"]
    assert "finding_count" not in job and "trufflehog_state" not in job


BROTLI = '9:00PM ERR error="could not read file: brotli: PADDING_1" path='


def test_text_files_named_like_archives_are_scanned(scan):
    folder = scan.target / "my app"
    folder.mkdir()
    (folder / "main.browser.ts").write_text("token\n", encoding="utf-8")
    (scan.target / "real.zip.old").write_bytes(b"PK\3\4\0\0")
    found = HIT.replace("app.cfg", "0/my app/main_browser.ts")
    proc, job, calls = scan(FAKE_STDERR=BROTLI + '"my app/main.browser.ts"', FAKE_REPORT_PLAIN=found)
    assert proc.returncode == 10, proc.stderr
    smoke.expect(job, status="failure", gitleaks_state="ran", gitleaks_dir_findings=1, finding_count=1)
    assert [call.split("|")[0].rsplit("/", 1)[1] for call in calls] == ["target", "plain"]
    (row,) = smoke.read(scan.out / "results/secrets/raw/gitleaks.json")
    assert row["File"] == "my app/main.browser.ts"
    # The ignore file of the folder names it by its own name.
    (scan.target / ".gitleaksignore").write_text("my app/main.browser.ts:generic-api-key:3\n", encoding="utf-8")
    proc, job, _ = scan(FAKE_REPORT_PLAIN=found)
    assert proc.returncode == 0 and job["finding_count"] == 0


@pytest.mark.parametrize("path", ["real.br", "lib.zip!main.browser.ts", "elsewhere.browser.ts"])
def test_an_archive_that_cannot_be_read_is_not_a_clean_result(scan, path):
    (scan.target / "main.browser.ts").write_text("x\n", encoding="utf-8")
    (scan.target / "real.br").write_bytes(b"\0\1\2")
    proc, job, _ = scan(FAKE_STDERR=BROTLI + path)
    assert proc.returncode == 20 and "reported an error" in job["reason"]


def test_a_text_file_named_like_an_archive_inside_one_is_not_a_clean_result(scan):
    with zipfile.ZipFile(scan.target / "app.jar", "w") as jar:
        jar.writestr("inner.zip", b"PK\3\4\0\0")
        jar.writestr("token.py", "x\n")
    proc, job, _ = scan()
    assert proc.returncode == 0, job
    with zipfile.ZipFile(scan.target / "app.jar", "a") as jar:
        jar.writestr("web/main.browser.js", "x\n")
    proc, job, _ = scan()
    assert proc.returncode == 20 and "app.jar!web/main.browser.js" in job["reason"]
    proc, _, _ = scan(SECRETS_MAX_ARCHIVE_DEPTH="0")
    assert proc.returncode == 0


def test_output_from_older_images_is_removed(scan):
    stale = scan.out / "results/secrets/raw/trufflehog.jsonl"
    stale.parent.mkdir(parents=True)
    stale.write_text('{"DetectorName":"old"}\n', encoding="utf-8")
    proc, _, calls = scan()
    assert proc.returncode == 0 and len(calls) == 1 and not stale.exists()


def test_git_history_is_scanned_with_the_folder(scan):
    git = ["git", "-C", str(scan.target), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "one"], check=True)
    history = HIT.replace('"Commit":""', '"Commit":"0123456789abcdef"')
    proc, job, calls = scan(FAKE_RC="42", FAKE_REPORT=HIT, FAKE_REPORT_GIT=history)
    assert proc.returncode == 10
    smoke.expect(job, gitleaks_dir_state="ran", gitleaks_git_state="ran", gitleaks_dir_findings=1,
                 gitleaks_git_findings=1, finding_count=2)
    assert [call.split("|", 1)[1].split()[0] for call in calls] == ["dir", "git"]
    assert "--no-textconv" in calls[1] and "--no-show-signature" in calls[1]
    report = smoke.read(scan.out / "results/secrets/raw/gitleaks.json")
    assert [row["Commit"] for row in report] == ["", "0123456789abcdef"]


@pytest.mark.parametrize("dot_git,reason", [
    ("folder", "git cannot read the checkout"),
    ("file", "git cannot read the checkout"),
    ("parent", "git cannot read the checkout"),
])
def test_unreadable_checkout_is_not_a_clean_result(scan, dot_git, reason):
    if dot_git == "parent":
        # An empty .git must not let git fall back to a repository above the target.
        subprocess.run(["git", "init", "-q", str(scan.target.parent)], check=True)
        (scan.target / ".git").mkdir()
    elif dot_git == "folder":
        (scan.target / ".git").mkdir()
    else:
        (scan.target / ".git").write_text("gitdir: /nonexistent/worktree\n", encoding="utf-8")
    # The image's working folder is the target, so run from there.
    proc, job, calls = scan(cwd=scan.target)
    assert proc.returncode == 20 and len(calls) == 1
    smoke.expect(job, gitleaks_dir_state="ran", gitleaks_git_state="error", gitleaks_state="error")
    assert reason in job["reason"]


def test_source_gitleaksignore_is_named(scan):
    (scan.target / ".gitleaksignore").write_text("# note\n\nabc:app.cfg:generic-api-key:3\n", encoding="utf-8")
    proc, job, _ = scan()
    assert proc.returncode == 0
    smoke.expect(job, source_gitleaksignore=".gitleaksignore", source_gitleaksignore_entries=1)
    assert ".gitleaksignore" in (scan.out / "logs/secrets.log").read_text(encoding="utf-8")


def test_image_pins_match_the_repository_check():
    dockerfile = (ROOT / "images/scanners/Dockerfile").read_text(encoding="utf-8")
    check = (ROOT / ".github/ci/check.sh").read_text(encoding="utf-8")
    version = re.search(r"^ARG GITLEAKS_VERSION=(\S+)$", dockerfile, re.M)[1]
    digest = re.search(r"^ARG GITLEAKS_SHA256=([0-9a-f]{64})$", dockerfile, re.M)[1]
    assert f"/v{version}/gitleaks_{version}_linux_x64.tar.gz" in check and f"'{digest}'" in check
    assert re.search(r"^\s+SECRETS_TOOLS=gitleaks \\$", dockerfile, re.M)
    wrapper = (ROOT / "images/secrets/run-secrets.sh").read_text(encoding="utf-8")
    assert ': "${SECRETS_TOOLS:=gitleaks}"' in wrapper


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="needs paths the test user cannot read")
@pytest.mark.parametrize("kind", ["file", "folder"])
def test_unreadable_paths_are_not_a_clean_result(scan, kind):
    private = scan.target / "private"
    private.mkdir()
    (private / "keys.cfg").write_text("x\n", encoding="utf-8")
    locked = private if kind == "folder" else private / "keys.cfg"
    locked.chmod(0)
    try:
        proc, job, _ = scan()
    finally:
        locked.chmod(0o700)
    assert proc.returncode == 20
    smoke.expect(job, status="error", gitleaks_state="error", unreadable_paths=1)
    assert "could not read 1 files or folders" in job["reason"]


def test_history_alone_is_enough_to_scan(scan):
    git = ["git", "-C", str(scan.target), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "one"], check=True)
    proc, job, _ = scan(FAKE_BYTES="0", FAKE_BYTES_GIT="100")
    assert proc.returncode == 0
    smoke.expect(job, status="success", gitleaks_dir_bytes=0, gitleaks_git_bytes=100)


def test_commit_message_author_and_email_are_blanked(scan):
    git = ["git", "-C", str(scan.target), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "one"], check=True)
    history = HIT.replace('"Commit":""', '"Commit":"0123456789abcdef","Message":"rotate value-in-message",'
                                         '"Author":"A Person","Email":"a@example.com"')
    proc, job, _ = scan(FAKE_RC="42", FAKE_REPORT=HIT, FAKE_REPORT_GIT=history)
    assert proc.returncode == 10
    raw = (scan.out / "results/secrets/raw/gitleaks.json").read_text(encoding="utf-8")
    assert "value-in-message" not in raw and "A Person" not in raw and "a@example.com" not in raw
    row = smoke.read(scan.out / "results/secrets/raw/gitleaks.json")[1]
    assert row["Commit"] == "0123456789abcdef" and row["Message"] == row["Author"] == row["Email"] == ""


def test_no_temporary_folder_is_not_a_clean_result(scan, tmp_path):
    proc, job, calls = scan(TMPDIR=str(tmp_path / "missing"))
    assert proc.returncode == 20 and calls == []
    smoke.expect(job, status="error")
    assert "cannot create a temporary folder" in job["reason"]
