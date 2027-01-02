"""Run the secrets wrapper with a stand-in scanner, without a container daemon."""

import gzip
import io
import json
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
    */probe/*)
        for what in "$@"; do :; done
        case "$what" in
            .) ;;
            *node_modules/*) echo "9:00PM DBG skipping file: global allowlist path=$what" >&2; exit 0 ;;
            *) exit 0 ;;
        esac
        find * -type d -name node_modules | sed 's/.*/9:00PM DBG skipping directory: global allowlist path=&/' >&2
        find * -type f -name '*.png' | sed 's/.*/9:00PM DBG skipping file: global allowlist path=&/' >&2
        exit "${FAKE_PROBE_RC:-0}"
        ;;
    */plain) report=${FAKE_REPORT_PLAIN:-[]}; FAKE_STDERR=; FAKE_RC=0; [ "$report" = '[]' ] || FAKE_RC=42 ;;
esac
[ "$report" = none ] || printf '%s' "$report" > "$out"
[ -z "${FAKE_NULS:-}" ] || printf '\000\000' >> "$out"
if [ "$1" = git ] && [ -n "${FAKE_STDERR_GIT:-}" ]; then FAKE_STDERR=$FAKE_STDERR_GIT; fi
[ -z "${FAKE_STDERR:-}" ] || echo "$FAKE_STDERR" >&2
bytes=${FAKE_BYTES:-100}
if [ "$1" = git ] && [ -n "${FAKE_BYTES_GIT:-}" ]; then bytes=$FAKE_BYTES_GIT; fi
[ "$bytes" = none ] || echo "9:00PM INF scanned ~$bytes bytes ($bytes) in 1ms" >&2
exit "${FAKE_RC:-0}"
"""
EMPTY_ZIP = b"PK\5\6" + b"\0" * 18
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
    # An error that names no file is not about one file.
    ({"FAKE_STDERR": "9:05PM ERR could not start"}, "reported an error"),
])
def test_scanner_problems_are_not_a_clean_result(scan, env, reason):
    proc, job, _ = scan(**env)
    assert proc.returncode == 20
    smoke.expect(job, status="error", gitleaks_state="error")
    assert reason in job["reason"]


def missing(scan):
    """What the last scan did not look at, as (code, path, commit)."""
    lines = (scan.out / "results/secrets/not-scanned.jsonl").read_text(encoding="utf-8").splitlines()
    return [(row["code"], row["path"], row.get("commit", "")) for row in map(json.loads, lines)]


def incomplete(scan, **env):
    """A scan that finds nothing, but could not look at everything. Return what is missing."""
    proc, job, _ = scan(**env)
    assert proc.returncode == 30, proc.stderr
    smoke.expect(job, status="failure", exit_code=30, finding_count=0, gitleaks_state="ran")
    assert "reason" not in job
    rows = missing(scan)
    assert job["not_scanned_count"] == len(rows) == sum(gap["count"] for gap in job["gaps"])
    assert {gap["code"] for gap in job["gaps"]} == {code for code, _, _ in rows}
    assert all(place in proc.stderr for _, place, _ in rows)
    return rows


@pytest.mark.parametrize("line,expected", [
    ("WRN skipping file: permission denied path=private.txt", ("NOT_READABLE", "private.txt", "")),
    ('WRN skipping directory error="permission denied" path=private', ("NOT_READABLE", "private", "")),
    ('WRN skipping error="input/output error" path=bad', ("FILE_NOT_READ", "bad", "")),
    ("WRN skipping archive: exceeds max archive depth max_archive_depth=4 path=a.zip!b.zip", ("ARCHIVE_TOO_DEEP", "a.zip!b.zip", "")),
    ('ERR error="could not read file: zip: not a valid zip file" path="big one.zip!a b.txt"', ("ARCHIVE_NOT_READ", "big one.zip!a b.txt", "")),
    ('ERR could not open archive inner file error="zip: unsupported" path=big.zip', ("ARCHIVE_NOT_READ", "big.zip", "")),
    ("ERR could not copy archive file path=big.zip", ("ARCHIVE_NOT_READ", "big.zip", "")),
    ('ERR error="could not read file: flate: corrupt" commit=0123abc path=big.zip!a', ("ARCHIVE_NOT_READ", "big.zip!a", "0123abc")),
    ('WRN issue reading file error="input/output error"', ("FILE_NOT_READ", "", "")),
])
def test_what_gitleaks_skips_is_named_and_does_not_stop_the_scan(scan, line, expected):
    assert incomplete(scan, FAKE_STDERR="9:23PM " + line) == [expected]


def test_a_secret_is_a_finding_also_when_something_was_not_read(scan):
    proc, job, _ = scan(FAKE_RC="42", FAKE_REPORT=HIT, FAKE_STDERR="9:23PM WRN skipping file: permission denied path=private.txt")
    assert proc.returncode == 10 and "reason" not in job
    assert [(gap["code"], gap["count"], gap["at"]) for gap in job["gaps"]] == [("NOT_READABLE", 1, ["private.txt"])]
    # The next scan does not keep the list.
    proc, job, _ = scan()
    assert proc.returncode == 0 and job["gaps"] == []
    assert not (scan.out / "results/secrets/not-scanned.jsonl").exists()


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
    write_zip(scan.target / "real.zip.old", **{"a.txt": b"x"})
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
    assert incomplete(scan, FAKE_STDERR=BROTLI + path) == [("ARCHIVE_NOT_READ", path, "")]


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
            write_zip(path, **{"inner.zip": EMPTY_ZIP, "log.gz": GZIP, name: data})
        else:
            with tarfile.open(path, "w:gz") as tar:
                for member, content in (("log.gz", GZIP), (name, data)):
                    info = tarfile.TarInfo(member)
                    info.size = len(content)
                    tar.addfile(info, io.BytesIO(content))

    write(scan.target / archive)
    assert incomplete(scan) == [("ARCHIVE_NOT_READ", f"{archive}!{name}", "")]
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
    assert incomplete(scan) == [("ARCHIVE_NOT_READ", "damaged.zip", ""), ("ARCHIVE_NOT_CHECKED", "a.tar.zst", "")]


def packed(name, data):
    """An archive with one file, by the ending of its name."""
    place = io.BytesIO()
    if name.endswith("zip"):
        write_zip(place, **{"a.txt": data, "inner.zip": data} if data[:2] == b"PK" else {"a.txt": data})
    else:
        with tarfile.open(fileobj=place, mode="w:gz" if name.endswith("gz") else "w") as tar:
            for member in ("a.txt", "b.txt"):
                info = tarfile.TarInfo(member)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return place.getvalue()


@pytest.mark.parametrize("name", ["app.zip", "app.tar", "app.tar.gz"])
def test_an_archive_that_is_cut_off_is_named(scan, name):
    whole = packed(name, bytes(range(256)) * 20)
    (scan.target / name).write_bytes(whole)
    assert scan()[0].returncode == 0
    (scan.target / name).write_bytes(whole[:len(whole) // 3])
    assert incomplete(scan) == [("ARCHIVE_NOT_READ", name, "")]


@pytest.mark.parametrize("place, value", [(20, 5), (10, 9)], ids=["comment", "count"])
def test_a_zip_with_a_wrong_end_is_named(scan, place, value):
    """Python opens these, and gitleaks reads nothing in them without a word."""
    data = bytearray(packed("a.zip", b"text"))
    data[data.rindex(b"PK\5\6") + place] = value
    (scan.target / "a.zip").write_bytes(data)
    assert incomplete(scan) == [("ARCHIVE_NOT_READ", "a.zip", "")]


def tar_header(place=0, value=b""):
    info = tarfile.TarInfo("a.txt")
    info.size = 5
    header = bytearray(info.tobuf(tarfile.GNU_FORMAT))
    header[place:place + len(value)] = value
    header[148:156] = b"%06o\0 " % tarfile.calc_chksums(header)[0]
    return bytes(header)


def test_old_and_empty_tar_files_are_no_gap(scan):
    old = bytearray(tar_header(257, bytes(8)))
    (scan.target / "old.tar").write_bytes(bytes(old) + b"token".ljust(512, b"\0") + bytes(1024))
    (scan.target / "empty.tar").write_bytes(bytes(10240))
    assert scan()[0].returncode == 0


def odd_archives():
    """Python reads all of these without a word. gitleaks does not, or not to the end."""
    body, end = b"token".ljust(512, b"\0"), bytes(1024)
    plain = packed("a.zip", b"text")
    folder, name = bytearray(plain), bytearray(plain)
    listed = plain.rindex(b"PK\1\2")
    folder[listed + 38:listed + 42] = (0o040755 << 16).to_bytes(4, "little")
    folder[listed + 5] = 3
    name[listed + 47] = 0
    longer = bytearray(plain)
    longer[listed + 28] = 200
    return {
        "number.tar": tar_header(341, b"\xff") + body + end,
        "no-end.tar": tar_header() + body,
        "two.tar": (tar_header() + body + end) * 2,
        "folder.tar": tar_header(100, b"0040644") + body + end,
        "two.zip": plain * 2,
        "folder.zip": bytes(folder),
        "name.zip": bytes(name),
        "list.zip": bytes(longer),
        "none.zip": b"\0\1\2\3" * 50,
    }


@pytest.mark.parametrize("name", odd_archives())
def test_an_archive_that_python_reads_but_gitleaks_does_not_is_named(scan, name):
    (scan.target / name).write_bytes(odd_archives()[name])
    ((code, path, _),) = incomplete(scan)
    assert (code, path.split("!")[0]) == ("ARCHIVE_NOT_READ", name)


def test_a_tar_file_with_a_damaged_header_is_named(scan):
    whole = bytearray(packed("app.tar", b"x\n"))
    whole[1024:1100] = b"\7" * 76  # the header of its second file
    (scan.target / "app.tar").write_bytes(whole)
    assert incomplete(scan) == [("ARCHIVE_NOT_READ", "app.tar", "")]


def test_a_damaged_archive_in_an_archive_is_named_with_the_one_around_it(scan):
    write_zip(scan.target / "out.zip", **{"in/inner.zip": EMPTY_ZIP})
    assert scan()[0].returncode == 0
    write_zip(scan.target / "out.zip", **{"in/inner.zip": b"PK\3\4\0\0"})
    assert incomplete(scan) == [("ARCHIVE_NOT_READ", "out.zip", ""), ("ARCHIVE_NOT_READ", "out.zip!in/inner.zip", "")]
    # Deeper than gitleaks goes, it says so itself.
    assert scan(SECRETS_MAX_ARCHIVE_DEPTH="1")[0].returncode == 0


def test_files_with_a_password_are_counted_for_their_archive(scan):
    path = scan.target / "locked.zip"
    write_zip(path, **{"a.txt": b"x", "b.txt": b"y", "c.txt": b"z"})
    data = bytearray(path.read_bytes())
    for start in [found.start() for found in re.finditer(re.escape(b"PK\1\2"), data)][:2]:
        data[start + 8] |= 1  # the mark for a password
    path.write_bytes(data)
    error = '9:00PM ERR error="could not read file: zip: not a valid zip file" path=locked.zip!a.txt'
    assert incomplete(scan, FAKE_STDERR=error) == [("ARCHIVE_NOT_READ", "locked.zip", "")]
    assert "files in it with a password: 2" in (scan.out / "results/secrets/not-scanned.jsonl").read_text(encoding="utf-8")


def commit_all(scan, *more):
    git = ["git", "-C", str(scan.target), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "init", "-q"], check=True)
    for step in (["add", "-A"], ["commit", "-qm", "one"], *more):
        subprocess.run([*git, *step], check=True)
    return subprocess.run([*git, "rev-list", "--reverse", "--all"], check=True, capture_output=True, text=True).stdout.split()


def test_archives_that_only_the_history_has_are_checked(scan):
    (scan.target / "lib").mkdir()
    (scan.target / "lib/cut one.zip").write_bytes(b"PK\3\4\0\0")
    (scan.target / "app.tar.gz.sig").write_bytes(b"\x89\0\1")  # no archive, and gitleaks reads no such file here either
    (scan.target / "notes.zip.txt").write_text("x\n", encoding="utf-8")
    (scan.target / "link.zip").symlink_to("lib/cut one.zip")
    first, _ = commit_all(scan, ["rm", "-q", "-r", "lib", "app.tar.gz.sig", "notes.zip.txt", "link.zip"], ["commit", "-qm", "two"])
    assert incomplete(scan, FAKE_REPORT_GIT="[]") == [("ARCHIVE_NOT_READ", "lib/cut one.zip", first[:7])]


def test_an_archive_without_a_mark_is_named_too(scan):
    # Brotli data has no mark. Neither this nor the zlib file has a zero byte, so git takes both for text.
    write_zip(scan.target / "all.zip", **{"app.tar.br": b"\x8b\x01\x80\xc1"})
    assert incomplete(scan) == [("ARCHIVE_NOT_CHECKED", "all.zip!app.tar.br", "")]
    (scan.target / "all.zip").unlink()
    (scan.target / "log.zz").write_bytes(b"\x78\x9c\x01\xc1")
    (scan.target / "log.br").write_bytes(b"\x8b\x01\x80\xc1")
    (scan.target / "text.zz").write_text("x = 1\n", encoding="utf-8")
    first, _ = commit_all(scan, ["rm", "-q", "*.zz", "log.br"], ["commit", "-qm", "two", "--allow-empty"])
    assert incomplete(scan, FAKE_REPORT_GIT="[]") == [("ARCHIVE_NOT_READ", "log.br", first[:7]), ("ARCHIVE_NOT_READ", "log.zz", first[:7])]


def test_an_archive_that_gitleaks_never_opens_is_named(scan):
    for folder in ("lib", "node_modules"):  # The policy of the fake skips the second.
        (scan.target / folder).mkdir()
        write_zip(scan.target / folder / "a.jar", a=b"x")
    write_zip(scan.target / "all.zip", **{"in/b.whl": b"\0", "c.txt": b"x"})
    (scan.target / "text.jar").write_text("x\n", encoding="utf-8")
    write_zip(scan.target / "old.whl", a=b"x")
    with (scan.target / "run.jar").open("wb") as file:  # It starts itself, with a script in front.
        file.write(b"#!/bin/sh\n" + b"# a line\n" * 1200 + (scan.target / "old.whl").read_bytes())
    commit_all(scan, ["rm", "-q", "old.whl"], ["commit", "-qm", "two"])
    write_zip(scan.target / "lib/a.jar", a=b"y")
    *_, last = commit_all(scan)
    proc, job, _ = scan(FAKE_REPORT_GIT="[]")
    assert proc.returncode == 0, proc.stderr
    assert jobs.lacks(job) == [("NOT_OPENED", 4)] and [row[:2] for row in missing(scan)] == [
        ("NOT_OPENED", "all.zip!in/b.whl"), ("NOT_OPENED", "lib/a.jar"), ("NOT_OPENED", "old.whl"), ("NOT_OPENED", "run.jar")]


@pytest.mark.parametrize("name", ["a.iso", "a.dmg", "a.deb"])
def test_a_disk_image_or_package_in_an_archive_is_named_as_not_opened(scan, name):
    write_zip(scan.target / "all.zip", **{f"in/{name}": b"\1\2"})
    (scan.target / name).write_bytes(b"\1\2")
    _, job, _ = scan()
    assert [row[:2] for row in missing(scan)] == [("NOT_OPENED", name), ("NOT_OPENED", f"all.zip!in/{name}")] and jobs.lacks(job) == [("NOT_OPENED", 2)]


def test_a_damaged_jar_in_an_archive_is_named(scan):
    write_zip(scan.target / "out.zip", **{"in/inner.jar": b"PK\3\4\0\0"})
    scan()
    assert "out.zip!in/inner.jar" in [row[1] for row in missing(scan)]

def test_an_archive_in_the_history_is_named_whatever_has_its_name_now(scan):
    names = ("text.jar", "empty.jar", "link.jar", "folder.jar")
    for name in names:
        write_zip(scan.target / name, a=b"x")
    write_zip(scan.target / "all.zip", **{"b.whl": b"\0", "text.war": b"x"})
    (scan.target / "never.pex").write_text("x\n", encoding="utf-8")
    first, *_ = commit_all(scan)
    for name in names:
        (scan.target / name).unlink()
    (scan.target / "text.jar").write_text("x\n", encoding="utf-8")
    (scan.target / "empty.jar").touch()
    (scan.target / "link.jar").symlink_to("text.jar")
    (scan.target / "folder.jar").mkdir()
    write_zip(scan.target / "all.zip", a=b"x")
    commit_all(scan)
    proc, _, _ = scan(FAKE_REPORT_GIT="[]")
    assert proc.returncode == 0 and missing(scan) == [("NOT_OPENED", name, first[:7]) for name in ("all.zip!b.whl", *sorted(names))]


def test_what_the_policy_skips_is_no_gap_in_the_history_either(scan):
    # The policy of the fake skips images and node_modules.
    for folder in ("node_modules", "libs"):
        (scan.target / folder).mkdir()
        write_zip(scan.target / folder / "lib.zip", a=b"x")
    commit_all(scan)
    said = '9:00PM ERR could not open archive inner file error="zip: unsupported compression algorithm" commit=1234567 path='
    assert scan(FAKE_STDERR=f"{said}node_modules/lib.zip")[0].returncode == 30  # said for the folder
    line = f"{said}node_modules/lib.zip"
    assert scan(FAKE_STDERR_GIT=line)[0].returncode == 0
    assert incomplete(scan, FAKE_STDERR_GIT=line.replace("node_modules", "libs")) == [("ARCHIVE_NOT_READ", "libs/lib.zip", "1234567")]


def left_out(scan, *lines, **env):
    (scan.target / ".spt-scan-exclude").write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    proc, job, _ = scan(**env)
    return proc.returncode, job, missing(scan) if (scan.out / "results/secrets/not-scanned.jsonl").exists() else []


def test_what_the_list_leaves_out_does_not_count_but_is_named(scan):
    (scan.target / "lib").mkdir()
    for name in ("lib/cut.zip", "old.zip"):
        (scan.target / name).write_bytes(b"PK\3\4\0\0")
    first, _ = commit_all(scan, ["rm", "-q", "old.zip"], ["commit", "-qm", "two"])
    code, job, rows = left_out(scan, "# Ours", "lib/*.zip", "old.zip")
    assert code == 0 and jobs.lacks(job) == [("LEFT_OUT", 2)] and [row[:2] for row in rows] == [("LEFT_OUT", "lib/cut.zip"), ("LEFT_OUT", "old.zip")]
    assert rows[1][2] == first[:7]
    # The list has the path of an archive that gitleaks opens in the history all the same.
    said = '9:00PM ERR could not open archive inner file error="zip: unsupported compression algorithm" path='
    assert left_out(scan, "lib", "old.zip", FAKE_STDERR_GIT=f"{said}old.zip!a.zip")[0] == 0
    # Something new counts again, and so does everything without the list.
    assert left_out(scan, "lib", "old.zip", FAKE_STDERR_GIT=f"{said}new.zip")[0] == 30
    assert left_out(scan, "lib")[0] == 30
    code, job, _ = left_out(scan, "lib", "old.zip", SCAN_EXCLUDE_FILE="none")
    assert code == 30 and jobs.lacks(job) == [("ARCHIVE_NOT_READ", 3)]  # one of them also in the history


def test_a_file_of_the_history_is_named_although_a_link_leads_to_its_name_today(scan):
    for folder in ("a", "b"):
        (scan.target / folder).mkdir()
        (scan.target / folder / "key.txt").write_text(folder, encoding="utf-8")
    first, _ = commit_all(scan, ["rm", "-rq", "a"], ["commit", "-qm", "two"])
    (scan.target / "a").symlink_to("b")
    assert [row[:3] for row in left_out(scan, "a/key.txt")[2]] == [("LEFT_OUT", "a/key.txt", first[:7])]


def test_the_list_can_leave_out_the_history(scan):
    commit_all(scan)
    code, job, rows = left_out(scan, ".git")
    assert code == 0 and job["gitleaks_git_state"] == "skipped" and rows == [("LEFT_OUT", ".git", "")]


@pytest.mark.parametrize("line, reason", [("a/../b", "Line 1 of .* is 'a/../b'"), ("**", "leaves out everything")])
def test_a_list_that_cannot_be_used_is_no_clean_result(scan, line, reason):
    commit_all(scan)
    code, job, _ = left_out(scan, line)
    assert code == 20 and re.search(reason, job["reason"]) and ";" not in job["reason"]


def test_the_list_is_a_file_that_can_be_read(scan, tmp_path):
    (scan.target / ".spt-scan-exclude").symlink_to("main.c")
    assert "is a link" in scan()[1]["reason"]
    (scan.target / ".spt-scan-exclude").unlink()
    assert "not a file that can be read" in scan(SCAN_EXCLUDE_FILE=str(tmp_path / "none"))[1]["reason"]
    (tmp_path / "list").write_text("main.c\n", encoding="utf-8")
    (scan.target / "b.c").write_text("x\n", encoding="utf-8")
    assert jobs.lacks(scan(SCAN_EXCLUDE_FILE=str(tmp_path / "list"))[1]) == [("LEFT_OUT", 1)]


def test_a_path_can_be_a_file_and_a_folder_in_two_commits(tmp_path):
    report = archive_names.Report(tmp_path, tmp_path / "work", 4)
    for path in ("lib.zip", "lib.zip/a.zip", "docs/b.zip", ""):
        report.missing("ARCHIVE_NOT_READ", [path], "it is damaged")
    for handle in report.files.values():
        handle.close()
    assert kept(tmp_path) == ["lib.zip", "docs/b.zip", ""]


def kept(tmp_path):
    """The rows that stay, for a policy that skips node_modules, s.bin and lib.zip/a.zip. A folder rule names no file in it."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/gitleaks").write_text("""#!/bin/sh
for what in "$@"; do :; done
say() { echo "9:00PM DBG skipping $1: global allowlist path=$2" >&2; }
[ "$what" != . ] || find * -type d -name node_modules -prune -o -type d -name s.bin -prune | while read -r path; do say directory "$path"; done
[ "$what" != . ] || for path in lib.zip/a.zip; do [ ! -f "$path" ] || say file "$path"; done
case "$what" in *node_modules/*) say file "$what" ;; esac
""", encoding="utf-8")
    (tmp_path / "bin/gitleaks").chmod(0o700)
    done = subprocess.run([sys.executable, "-I", archive_names.__file__, "kept", tmp_path / "work", "policy"], check=True,
                          capture_output=True, text=True, env={**os.environ, "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"})
    return [json.loads(line)["path"] for line in done.stdout.splitlines()]


def test_the_policy_counts_only_where_gitleaks_uses_it(tmp_path):
    report = archive_names.Report(tmp_path, tmp_path / "work", 4)
    skipped = (["s.bin/a.zip"], ["node_modules/a.zip", "b.zip"], ["a.zip", "node_modules/b.zip"])
    for parts in (*skipped, ["a.zip", "s.bin/b.zip"], ["a.zip", "in.zip", "node_modules/c.zip"]):
        report.missing("ARCHIVE_NOT_READ", parts, "it is damaged")
    for name in ("s.bin/a.zip", "node_modules/a.zip"):
        report.missing("ARCHIVE_NOT_READ", [name], "it is damaged", commit="1234567")
    for handle in report.files.values():
        handle.close()
    assert kept(tmp_path) == ["a.zip!s.bin/b.zip", "a.zip!in.zip!node_modules/c.zip", "s.bin/a.zip"]


def test_a_mark_in_the_name_of_a_folder_does_not_make_it_a_file_that_the_policy_skips(tmp_path):
    (tmp_path / "history").mkdir()
    names = ["s.bin/x.zip", "a!node_modules/x.zip", "node_modules/y.zip", "b", "b!node_modules/z.zip"]
    (tmp_path / "history/outer.txt").write_text("".join(f"{name}\0" for name in names), encoding="utf-8")
    (tmp_path / "rows").write_text("".join(json.dumps({"code": "ARCHIVE_NOT_READ", "path": path, "why": "x"}) + "\n"
                                           for path in (names[0], names[1], names[2], f"{names[2]}!in.zip", names[4])), encoding="utf-8")
    report = archive_names.Report(tmp_path / "rows", tmp_path / "work", 0)
    archive_names.rows(report)
    for handle in report.files.values():
        handle.close()
    assert kept(tmp_path) == [names[0], names[1], names[4]]


def test_a_disk_image_that_starts_with_zeros_is_no_tar_file():
    data = gzip.compress(bytes(4096) + b"x" * 512)
    assert not archive_names.holds_tar(data, io.BytesIO(data))


@pytest.mark.parametrize("name", ["backup.zip", "backup.gz"])
def test_a_compressed_tar_file_is_scanned_whatever_its_name(tmp_path, name):
    target, work = tmp_path / "target", tmp_path / "work"
    target.mkdir()
    with tarfile.open(target / name, "w:gz") as archive:
        archive.add(__file__, "inside.py")
    report = archive_names.Report(target, work, 4)
    archive_names.files(report)
    assert [path.name for path in (work / "plain").rglob("*") if path.is_file()] == [name.replace(".", "-") + ".tar.gz"]


def test_attributes_of_the_target_do_not_hide_its_history(scan, tmp_path):
    (scan.target / ".gitattributes").write_text("* -diff\n", encoding="utf-8")
    commit_all(scan)
    (tmp_path / "fake-bin/git").write_text(f"""#!/bin/sh
echo "${{GIT_ATTR_SOURCE:-none}}" >> {tmp_path}/attributes
exec {shutil.which("git")} "$@"
""", encoding="utf-8")
    (tmp_path / "fake-bin/git").chmod(0o700)
    assert scan()[0].returncode == 0
    # The empty tree has no .gitattributes.
    assert "4b825dc642cb6eb9a060e54bf8d69288fbee4904" in (tmp_path / "attributes").read_text(encoding="utf-8").splitlines()


def test_a_file_that_cannot_be_copied_is_named(tmp_path, monkeypatch):
    target, work = tmp_path / "target", tmp_path / "work"
    target.mkdir()
    (target / "main.browser.ts").write_text("x\n", encoding="utf-8")

    def full(_from, to):
        Path(to).write_bytes(b"x")
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(archive_names.shutil, "copyfile", full)
    report = archive_names.Report(target, work, 4)
    archive_names.files(report)
    for handle in report.files.values():
        handle.close()
    (row,) = map(json.loads, (work / "archives.jsonl").read_text(encoding="utf-8").splitlines())
    assert row["path"] == "main.browser.ts" and "No space left on device" in row["why"]
    assert not list((work / "plain").rglob("*.ts")) and not (work / "copied.txt").read_text(encoding="utf-8")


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
    assert incomplete(scan) == [("ARCHIVE_NOT_READ", "app.tar.gz!dist/latest.tar.gz", "")]


def test_a_zip_file_with_a_program_in_front_is_checked(scan):
    path = scan.target / "setup.zip"
    write_zip(path, **{"notes.zip.txt": b"x\n"})
    path.write_bytes(b"#!/bin/sh\n" + path.read_bytes())
    assert incomplete(scan) == [("ARCHIVE_NOT_READ", "setup.zip!notes.zip.txt", "")]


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
        # gitleaks says it too, and it counts once.
        assert incomplete(scan, FAKE_STDERR="9:23PM WRN skipping: permission denied path=" + str(locked.relative_to(scan.target))) == [
            ("NOT_READABLE", str(locked.relative_to(scan.target)), "")]
    finally:
        locked.chmod(0o700)


def test_history_alone_is_enough_to_scan(scan):
    git = ["git", "-C", str(scan.target), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "one"], check=True)
    proc, job, _ = scan(FAKE_BYTES="0", FAKE_BYTES_GIT="100")
    assert proc.returncode == 0
    smoke.expect(job, status="success", gitleaks_dir_bytes=0, gitleaks_git_bytes=100)


def test_an_error_about_a_misnamed_file_in_history_is_not_a_clean_result(scan):
    (scan.target / "main.browser.ts").write_text("x\n", encoding="utf-8")
    commit_all(scan)
    # The copy of the file in the folder was scanned, that in the history was not.
    error = BROTLI.replace("path=", "commit=0123abc path=")
    assert incomplete(scan, FAKE_STDERR=error + "main.browser.ts") == [("ARCHIVE_NOT_READ", "main.browser.ts", "0123abc")]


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
