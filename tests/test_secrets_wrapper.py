"""Run the secrets wrapper with a stand-in scanner, without a container daemon."""

import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import jobs
import pytest

from images.scanners.secrets import archive_names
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
    */probe)
        find * -type d -name node_modules | sed 's/.*/9:00PM DBG skipping directory: global allowlist path=&/' >&2
        find * -type f -name '*.png' | sed 's/.*/9:00PM DBG skipping file: global allowlist path=&/' >&2
        exit "${FAKE_PROBE_RC:-0}"
        ;;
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
GZIP = b"\x1f\x8b\x08\0"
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

    def run(cwd=None, raw=False, **env):
        settings = {
            "PATH": path, "TARGET_REPO": str(target), "SECRETS_CONFIG": str(ROOT / "images/scanners/secrets/gitleaks.toml"),
            "FAKE_LOG": str(calls), "FAKE_RC": "0", "FAKE_REPORT": "[]",
        }
        settings.update(env)
        proc = installed("run-secrets", out, "secrets-test", check=False, **({"cwd": cwd} if cwd else {}), **settings)
        if raw:
            return proc
        job = jobs.scanned(proc, out / "job-report.json")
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
    assert "reason" not in job and "trufflehog_state" not in job and job["gaps"] == []
    (call,) = calls
    cwd, args = call.split("|", 1)
    assert cwd == str(scan.target.resolve())
    for option in ("dir ", "--redact=100", "--ignore-gitleaks-allow", "--max-archive-depth 4",
                   "--config " + str(ROOT / "images/scanners/secrets/gitleaks.toml"), "--exit-code 42"):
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
    found = HIT.replace("app.cfg", "0/my app/main-browser.ts")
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


def test_a_finding_in_a_copy_does_not_replace_others(scan):
    (scan.target / "a.zip.txt").write_text("x\n", encoding="utf-8")
    # Two tokens in one encoded string have the same place.
    twice = HIT[:-1] + "," + HIT[1:]
    copy = HIT.replace("app.cfg", "0/a-zip.txt")
    proc, job, _ = scan(FAKE_RC="42", FAKE_REPORT=twice, FAKE_REPORT_PLAIN=copy, FAKE_BYTES="100")
    assert proc.returncode == 10 and job["finding_count"] == 3 and job["gitleaks_dir_bytes"] == 200
    # gitleaks can also read such a file under its own name. Then it counts once.
    proc, job, _ = scan(FAKE_RC="42", FAKE_REPORT=HIT.replace("app.cfg", "a.zip.txt"), FAKE_REPORT_PLAIN=copy)
    assert proc.returncode == 10 and job["finding_count"] == 1


@pytest.mark.parametrize("report", ["none", "{}"])
def test_a_failed_scan_of_the_copies_is_not_a_clean_result(scan, report):
    (scan.target / "a.zip.txt").write_text("x\n", encoding="utf-8")
    proc, job, _ = scan(FAKE_REPORT_PLAIN=report)
    assert proc.returncode == 20 and "gitleaks plain wrote" in job["reason"]


def test_a_failed_look_at_the_policy_is_not_a_clean_result(scan):
    write_zip(scan.target / "app.zip", **{"notes.zip.txt": b"x\n"})
    proc, job, _ = scan(FAKE_PROBE_RC="1")
    assert proc.returncode == 20 and "cannot check the files" in job["reason"]


def write_zip(path, **members):
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)


@pytest.mark.parametrize("name,data", [
    ("web/main.browser.js", b"x\n"), ("notes.zip.txt", b""), ("app.tar.gz.sig", b"\x89\0\1"), ("main.browser.js.gz", GZIP),
])
@pytest.mark.parametrize("archive", ["app.zip", "app.tar.gz"])
def test_an_archive_that_gitleaks_does_not_read_to_the_end_is_not_a_clean_result(scan, archive, name, data):
    def write(path):
        if archive.endswith("zip"):
            write_zip(path, **{"inner.zip": b"PK\3\4\0\0", "log.gz": GZIP, name: data})
        else:
            with tarfile.open(path, "w:gz") as tar:
                for member, content in (("log.gz", GZIP), (name, data)):
                    info = tarfile.TarInfo(member)
                    info.size = len(content)
                    tar.addfile(info, io.BytesIO(content))

    write(scan.target / archive)
    proc, job, _ = scan()
    assert proc.returncode == 20 and f"{archive}!{name}" in job["reason"]
    proc, _, _ = scan(SECRETS_MAX_ARCHIVE_DEPTH="0")
    assert proc.returncode == 0
    # The policy skips this folder, and gitleaks does not open files with these names.
    (scan.target / "node_modules/p").mkdir(parents=True)
    (scan.target / archive).rename(scan.target / "node_modules/p" / archive)
    for other in ("app.jar", "app.whl", "app.tgz"):
        write(scan.target / other)
    proc, job, _ = scan()
    assert proc.returncode == 0, job


def test_members_that_the_policy_skips_do_not_count(scan):
    write_zip(scan.target / "cache.zip", **{"node_modules/nanoid/index.browser.js": b"x\n", "log.gz": GZIP,
                                            "x.browser.png": b"\x89PNG\0"})
    proc, job, _ = scan()
    assert proc.returncode == 0, job


def test_archives_that_cannot_be_checked_are_named(scan):
    (scan.target / "a.tar.zst").write_bytes(b"\x28\xb5\x2f\xfd\0")
    (scan.target / "damaged.zip").write_bytes(b"PK\3\4\0\0")
    proc, job, _ = scan()
    assert proc.returncode == 0 and job["unchecked_archives"] == 2 and jobs.lacks(job) == [("ARCHIVES_NOT_CHECKED", 2)]
    log = (scan.out / "logs/secrets.log").read_text(encoding="utf-8")
    assert "a.tar.zst" in log and "damaged.zip" in log


def test_a_link_stops_gitleaks_in_a_tar_file(scan):
    def write(*links):
        with tarfile.open(scan.target / "app.tar.gz", "w:gz") as tar:
            for name in links:
                info = tarfile.TarInfo(name)
                info.type, info.linkname = tarfile.SYMTYPE, "app-1.0"
                tar.addfile(info)

    write("latest.zst", "latest.tar", "latest")
    assert scan()[0].returncode == 0
    write("latest", "dist/latest.tar.gz")
    proc, job, _ = scan()
    assert proc.returncode == 20 and "app.tar.gz!dist/latest.tar.gz" in job["reason"]


def test_a_zip_file_with_a_program_in_front_is_checked(scan):
    path = scan.target / "setup.zip"
    write_zip(path, **{"notes.zip.txt": b"x\n"})
    path.write_bytes(b"#!/bin/sh\n" + path.read_bytes())
    proc, job, _ = scan()
    assert proc.returncode == 20 and "setup.zip!notes.zip.txt" in job["reason"]


@pytest.mark.parametrize("name,start,expected", [
    ("main.c", b"x\n", None),
    ("main.browser.ts", b"x\n", "main-browser.ts"),
    ("Notes.ZIP.txt", b"\0x\n", "Notes-ZIP.txt"),
    ("notes.zip.txt.gz", GZIP, "notes-zip.txt-gz.gz"),
    ("site.br.tar.gz", GZIP, "site-br-tar-gz.tar.gz"),
    ("old.gz", b"PK\3\4", "old-gz.zip"),
    ("real.zip", b"PK\3\4", None),
    ("real.tar.gz", GZIP, None),
    ("real.tar", b"\0" * 257 + b"ustar", None),
    ("real.br", b"\x0b\2\x80", None),
    ("main.browser.js", b"x\1\0", "main-browser.js"),
    ("notes.zip.txt", b"\xff\xfex\0", "notes-zip.txt"),
    ("real.lz", b"LZIP", None),
    ("rootfs.lzma", b"x\n", None),
    ("empty.zip", b"PK\5\6", None),
    ("real.rar", b"Rar!\x1a\x07", None),
    ("real.bz2", b"BZh9", None),
    ("real.s2", b"\xff\x06\0\0S2sTwO", None),
    ("page.zz", b"\x78\x9c", None),
])
def test_a_copy_has_a_name_that_fits_its_content(name, start, expected):
    assert archive_names.fitting_name(name, start) == expected
    assert not expected or archive_names.fitting_name(expected, start) is None


@pytest.mark.parametrize("ending", ["7z", "br", "bz2", "gz", "lz4", "rar", "s2", "sz", "tar", "xz", "zip",
                                    "zst", "zz"])
def test_every_ending_that_gitleaks_takes_for_an_archive_is_known(ending):
    assert archive_names.fitting_name(f"a.{ending}x.md", b"x\n") == f"a-{ending}x.md"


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
    assert jobs.lacks(job) == [("FINDINGS_IGNORED", 1)]
    assert ".gitleaksignore" in (scan.out / "logs/secrets.log").read_text(encoding="utf-8")


def test_image_pins_match_the_repository_check():
    dockerfile = (ROOT / "images/scanners/Dockerfile").read_text(encoding="utf-8")
    check = (ROOT / ".github/ci/check.sh").read_text(encoding="utf-8")
    version = re.search(r"^ARG GITLEAKS_VERSION=(\S+)$", dockerfile, re.M)[1]
    digest = re.search(r"^ARG GITLEAKS_SHA256=([0-9a-f]{64})$", dockerfile, re.M)[1]
    assert f"/v{version}/gitleaks_{version}_linux_x64.tar.gz" in check and f"'{digest}'" in check
    assert re.search(r"^\s+SECRETS_TOOLS=gitleaks \\$", dockerfile, re.M)
    wrapper = (ROOT / "images/scanners/secrets/run-secrets.sh").read_text(encoding="utf-8")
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


def test_an_error_about_a_misnamed_file_in_history_is_not_a_clean_result(scan):
    git = ["git", "-C", str(scan.target), "-c", "user.name=t", "-c", "user.email=t@t"]
    (scan.target / "main.browser.ts").write_text("x\n", encoding="utf-8")
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "one"], check=True)
    proc, job, _ = scan(FAKE_STDERR=BROTLI + "main.browser.ts")
    assert proc.returncode == 20 and "gitleaks git reported an error" in job["reason"]
    assert "gitleaks dir" not in job["reason"]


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


def test_archives_that_nobody_opened_are_a_gap(scan):
    assert jobs.lacks(scan(SECRETS_MAX_ARCHIVE_DEPTH="0")[1]) == [("ARCHIVES_NOT_OPENED", None)]


@pytest.mark.parametrize("command", ["run-secrets", "run-sbom"])
def test_a_reader_of_standard_error_that_went_away_leaves_one_answer(scan, tmp_path, command):
    """The end of a pipe that nobody reads stops a program that writes to it."""
    (tmp_path / "fake-bin/syft").write_text("#!/bin/sh\nprintf '{}' > \"${3#*=}\"\n", encoding="utf-8")
    (tmp_path / "fake-bin/syft").chmod(0o700)
    reader, writer = os.pipe()
    os.close(reader)
    out = tmp_path / "unread"
    proc = subprocess.run([tmp_path / "runtime" / command], cwd=tmp_path, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=writer,
                          text=True, timeout=20, env={
        "PATH": os.pathsep.join((str(tmp_path / "fake-bin"), str(tmp_path / "runtime"), str(Path(sys.executable).parent), os.defpath)),
        "SPT_LIB": str(tmp_path / "runtime"), "SPT_SCHEMA": str(ROOT / "schemas/job-report.schema.json"), "ARTIFACTS_DIR": str(out),
        "TARGET_REPO": str(scan.target), "SECRETS_CONFIG": str(ROOT / "images/scanners/secrets/gitleaks.toml"),
        "FAKE_LOG": str(tmp_path / "unread.log"), "FAKE_RC": "0", "FAKE_REPORT": "[]"})
    os.close(writer)
    job = jobs.scanned(proc, out / "job-report.json")
    assert proc.returncode == 20 == job["exit_code"] and "stopped unexpectedly" in job["reason"]


def test_an_answer_that_nobody_can_take_is_one_line_of_error(scan):
    emit = scan.out.parent / "runtime/emit-job-report"
    with open("/dev/full", "wb", buffering=0) as full:
        proc = subprocess.run([emit, "--only-print", "--tool", "sample"], stdout=full, stderr=subprocess.PIPE, text=True, timeout=20,
                              env={"PATH": os.environ["PATH"], "SPT_SCHEMA": str(ROOT / "schemas/job-report.schema.json")})
    # A Python without the package jsonschema also warns that it checks no schema.
    told = [line for line in proc.stderr.splitlines() if not line.startswith("[WARN] jsonschema not installed")]
    assert proc.returncode == 1 and len(told) == 1 and "No space left" in told[0]


def test_a_report_that_cannot_be_written_is_told_to_the_program(scan, tmp_path):
    jobs.unwritable_report(tmp_path)
    jobs.not_written(scan(raw=True), scan.out, "secrets")


def test_the_answer_is_only_for_a_program_that_reads_it(scan):
    """SPT's own screen starts the same scan and reads its files."""
    assert "spt.answer" not in scan(raw=True, SPT_STEPS="1").stdout and jobs.report(scan.out / "job-report.json")["finding_count"] == 0


def test_a_stop_while_the_report_is_written_leaves_no_clean_report(scan, tmp_path):
    # The stand-in writes the real report and then stops the wrapper, once.
    emit, first = tmp_path / "fake-bin/emit-job-report", tmp_path / "first"
    emit.write_text(f"""#!/bin/bash
"{tmp_path}/runtime/emit-job-report" "$@" || exit 1
[[ -e "{first}" ]] || {{ touch "{first}"; kill -TERM $PPID; }}
""", encoding="utf-8")
    emit.chmod(0o700)
    proc, job, _ = scan()
    assert first.exists() and proc.returncode == 20
    smoke.expect(job, status="error", reason="the wrapper was stopped")
    assert not list((scan.out / "results").rglob("gitleaks.json"))
