"""The hidden-text check. Planted characters are made with chr(), never stored in the repository."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/check_agent_text.py"

PLANTED = {
    "bidi control": [0x202A, 0x202E, 0x2066, 0x2069, 0x200E, 0x200F, 0x061C],
    "zero-width character": [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF],
    "invisible character": [0x00AD, 0x115F, 0x1160, 0x180E, 0x2061, 0x2064, 0x206A, 0x206F, 0x3164,
                            0xFFF9, 0xFFFB],
    "tag character": [0xE0000, 0xE0041, 0xE007F],
    "control character": [0x00, 0x07, 0x0B, 0x1B, 0x7F, 0x80, 0x85, 0x9F],
}
CASES = [(label, code) for label, codes in PLANTED.items() for code in codes]


def check(*args, cwd=None):
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], cwd=cwd,
                          capture_output=True, text=True, timeout=30)


def write(path, text):
    path.write_bytes(text.encode("utf-8"))
    return path


@pytest.mark.parametrize(("label", "code"), CASES, ids=[f"U+{code:04X}" for _, code in CASES])
def test_each_planted_character_fails(tmp_path, label, code):
    target = write(tmp_path / "guide.md", f"# Title\nkeep {chr(code)}this\n")
    proc = check(target)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert proc.stdout.startswith(f"{target}:2:6: U+{code:04X} ")
    assert f"({label})" in proc.stdout
    assert chr(code) not in proc.stdout


def test_clean_text_passes(tmp_path):
    text = "Tab\there.\nWindows line\r\nAccents \u00e9, dashes \u2014, boxes \u251c\u2500\u2500, robot \U0001F916.\n"
    write(tmp_path / "notes.md", text)
    proc = check(tmp_path / "notes.md")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout == "" and "Checked 1 files" in proc.stderr


def test_a_leading_byte_order_mark_fails(tmp_path):
    # No tracked file has a BOM, so there is no exception for one at byte 0.
    target = tmp_path / "bom.txt"
    target.write_bytes(b"\xef\xbb\xbfplain\n")
    proc = check(target)
    assert proc.returncode == 1
    assert proc.stdout.startswith(f"{target}:1:1: U+FEFF ")


def test_an_emoji_joiner_sequence_fails(tmp_path):
    # No tracked file uses one, so there is no allowlist for emoji ZWJ sequences.
    target = write(tmp_path / "emoji.md", "team " + chr(0x1F469) + chr(0x200D) + chr(0x1F4BB) + "\n")
    proc = check(target)
    assert proc.returncode == 1
    assert f"{target}:1:7: U+200D ZERO WIDTH JOINER" in proc.stdout


def test_a_carriage_return_inside_a_line_fails(tmp_path):
    target = write(tmp_path / "overwrite.txt", "shown\rhidden\r\nnext\r\n")
    proc = check(target)
    assert proc.returncode == 1
    assert proc.stdout.splitlines()[0] == f"{target}:1:6: U+000D (control character)"
    assert len(proc.stdout.splitlines()) == 1


def test_invalid_utf8_and_nul_are_not_skipped_as_binary(tmp_path):
    invalid = tmp_path / "latin1.txt"
    invalid.write_bytes(b"ok\ncaf\xe9\n")
    with_nul = write(tmp_path / "nul.txt", "a" + chr(0) + "b " + chr(0x202E) + "\n")
    proc = check(invalid, with_nul)
    assert proc.returncode == 1
    lines = proc.stdout.splitlines()
    assert f"{invalid}:2:4: not valid UTF-8" in lines
    assert any(line.startswith(f"{with_nul}:1:2: U+0000 ") for line in lines)
    assert any(line.startswith(f"{with_nul}:1:5: U+202E ") for line in lines)


def test_directories_are_searched(tmp_path):
    write(tmp_path / "clean.md", "fine\n")
    (tmp_path / "deep").mkdir()
    write(tmp_path / "deep/tool.py", 'HELP = "read' + chr(0xE0049) + '"\n')
    proc = check(tmp_path)
    assert proc.returncode == 1
    assert "deep" in proc.stdout and "U+E0049" in proc.stdout
    assert "Checked 2 files" in proc.stderr


def test_a_missing_path_is_an_error(tmp_path):
    proc = check(tmp_path / "absent.md")
    assert proc.returncode == 2


def git(work, *args):
    return subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
                          cwd=work, check=True, capture_output=True, text=True, timeout=30).stdout.strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    if not shutil.which("git"):
        pytest.skip("git is not installed")
    home = tmp_path / "home"
    home.mkdir()
    for name, value in {
        "HOME": str(home), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }.items():
        monkeypatch.setenv(name, value)
    work = tmp_path / "repo"
    work.mkdir()
    git(work, "init", "-q", "-b", "main")
    write(work / "README.md", "clean\n")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", "Start")
    return work


def commit(repo, message):
    note = repo.parent / "message.txt"
    write(note, message)
    write(repo / "README.md", (repo / "README.md").read_text(encoding="utf-8") + "more\n")
    git(repo, "commit", "-q", "-a", "-F", str(note))
    return git(repo, "rev-parse", "HEAD")


def test_tracked_files_are_checked_by_default(repo):
    assert check(cwd=repo).returncode == 0
    write(repo / "docs.md", "use " + chr(0x2067) + "this\n")
    git(repo, "add", "docs.md")
    proc = check(cwd=repo)
    assert proc.returncode == 1
    assert proc.stdout.startswith("docs.md:1:5: U+2067 ")
    assert "Checked 2 tracked path names and 2 tracked files" in proc.stderr


def test_untracked_files_and_binary_files_with_text_unset_are_skipped(repo):
    write(repo / "scratch.md", chr(0x202E) + "\n")
    (repo / "bundle.tar").write_bytes(b"\x00\xff" + chr(0x202E).encode("utf-8"))
    write(repo / ".gitattributes", "*.tar -text\n")
    git(repo, "add", "bundle.tar", ".gitattributes")
    proc = check(cwd=repo)
    assert proc.returncode == 0, proc.stdout
    # The skip is never silent.
    assert "Skipped bundle.tar: its text attribute is unset and it is not UTF-8" in proc.stderr
    assert "Checked 3 tracked path names and 2 tracked files" in proc.stderr


def test_text_unset_does_not_hide_utf8_content(repo):
    # One .gitattributes line must not exempt a planted character in a file that is valid UTF-8.
    write(repo / "planted.md", "keep " + chr(0x202E) + "this\r\n")
    write(repo / ".gitattributes", "*.md -text\n")
    git(repo, "add", "planted.md", ".gitattributes")
    proc = check(cwd=repo)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert proc.stdout.startswith("planted.md:1:6: U+202E ")
    assert "Skipped" not in proc.stderr
    assert "Checked 3 tracked path names and 3 tracked files" in proc.stderr


def test_a_tracked_file_that_is_not_utf8_names_the_fix(repo):
    (repo / "image.png").write_bytes(b"head\n\x89PNG\n")
    git(repo, "add", "image.png")
    proc = check(cwd=repo)
    assert proc.returncode == 1
    assert proc.stdout.strip() == \
        "image.png:2:1: not valid UTF-8; if it is binary, mark it binary or -text in .gitattributes"


def test_symlinks_and_submodules_are_not_read(repo):
    # Their content is skipped; reading them would follow a link or open a directory.
    blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=repo, input="missing-target",
                          check=True, capture_output=True, text=True).stdout.strip()
    head = git(repo, "rev-parse", "HEAD")
    git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},dangling")
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{head},vendor/sub")
    (repo / "vendor" / "sub").mkdir(parents=True)
    names = 3
    if hasattr(os, "symlink") and os.name != "nt":
        write(repo / "untracked.md", "planted " + chr(0x202E) + "\n")
        os.symlink("untracked.md", repo / "link.md")
        git(repo, "add", "link.md")
        names += 1
    proc = check(cwd=repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"Checked {names} tracked path names and 1 tracked files" in proc.stderr


@pytest.mark.parametrize("skipped", [False, True], ids=["text", "unset-text"])
def test_a_hidden_character_in_a_file_name_fails(repo, skipped):
    # The name is checked even when the content is skipped.
    name = "report" + chr(0x202E) + "fdp.sh"
    if skipped:
        (repo / name).write_bytes(b"\xff\n")
        write(repo / ".gitattributes", "*.sh -text\n")
    else:
        write(repo / name, "echo ok\n")
    git(repo, "add", "-A")
    proc = check(cwd=repo)
    assert proc.returncode == 1
    assert "file name column 7: U+202E" in proc.stdout
    assert ("Skipped report" in proc.stderr) is skipped


def test_a_directory_argument_skips_git_metadata(repo):
    write(repo / ".git" / "planted", chr(0x202E) + "\n")
    proc = check(repo)
    assert proc.returncode == 0, proc.stdout
    assert "Checked 1 files" in proc.stderr


def test_a_planted_commit_message_fails(repo):
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, "Fix the reader\n\nKeep the check.\n")
    assert check("--commits", f"{base}..HEAD", cwd=repo).returncode == 0
    planted = commit(repo, "Tidy\n\nWhy: " + chr(0x202E) + "nothing to see\n")
    commit(repo, "Clean again\n")
    proc = check("--commits", f"{base}..HEAD", cwd=repo)
    assert proc.returncode == 1
    assert proc.stdout.strip() == f"commit {planted[:12]}:3:6: U+202E RIGHT-TO-LEFT OVERRIDE (bidi control)"
    assert "Checked 3 commit messages" in proc.stderr


def test_a_planted_commit_subject_fails(repo):
    base = git(repo, "rev-parse", "HEAD")
    planted = commit(repo, "Add" + chr(0x200B) + " docs\n")
    proc = check("--commits", f"{base}..HEAD", cwd=repo)
    assert proc.returncode == 1
    assert proc.stdout.startswith(f"commit {planted[:12]}:1:4: U+200B ")


def test_a_bad_commit_range_is_an_error(repo):
    proc = check("--commits", "missing..HEAD", cwd=repo)
    assert proc.returncode == 2
    assert proc.stdout == ""


# Dependabot puts U+200B after each "@" in the release notes it quotes, so no one is notified.
MENTION = "@" + chr(0x200B)


def test_a_mention_escape_passes_in_pull_request_text(tmp_path):
    body = write(tmp_path / "pr.txt", f"Bump lib\n\nThanks {MENTION}alice and {MENTION}bob.\r\n")
    proc = check("--pr-text", body, cwd=tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Checked the pull request text" in proc.stderr
    assert "tracked" not in proc.stderr


@pytest.mark.parametrize(("text", "column", "code"), [
    ("a" + chr(0x200B) + "b", 2, 0x200B),
    (chr(0x200B) + "@b", 1, 0x200B),
    ("@" + chr(0x200C) + "b", 2, 0x200C),
    (MENTION + chr(0x200B) + "b", 3, 0x200B),
    ("@" + chr(0x202E) + "b", 2, 0x202E),
], ids=["not-after-at", "before-at", "other-zero-width", "second-one", "bidi-after-at"])
def test_other_hidden_characters_still_fail_in_pull_request_text(tmp_path, text, column, code):
    body = write(tmp_path / "pr.txt", f"Title\n\n{text}\n")
    proc = check("--pr-text", body)
    assert proc.returncode == 1
    lines = proc.stdout.splitlines()
    assert len(lines) == 1 and lines[0].startswith(f"{body}:3:{column}: U+{code:04X} "), lines


def test_a_mention_escape_still_fails_in_files(tmp_path, repo):
    target = write(tmp_path / "notes.md", f"cc {MENTION}alice\n")
    proc = check(target)
    assert proc.returncode == 1
    assert proc.stdout.startswith(f"{target}:1:5: U+200B ")
    write(repo / "CHANGELOG.md", f"cc {MENTION}alice\n")
    git(repo, "add", "CHANGELOG.md")
    proc = check(cwd=repo)
    assert proc.returncode == 1
    assert proc.stdout.startswith("CHANGELOG.md:1:5: U+200B ")


def test_a_mention_escape_passes_in_a_merge_commit(repo):
    # With merge_commit_message=PR_BODY the merge commit carries the escaped release notes.
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "bump")
    commit(repo, "Bump lib\n")
    git(repo, "checkout", "-q", "main")
    note = write(repo.parent / "merge.txt", f"Bump lib (#1)\n\nRelease notes thank {MENTION}alice.\n")
    git(repo, "merge", "-q", "--no-ff", "-F", str(note), "bump")
    proc = check("--commits", f"{base}..HEAD", cwd=repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Checked 2 commit messages" in proc.stderr


CHECK_SH = ROOT / ".github/ci/check.sh"
CI_VARIABLES = ("EVENT_NAME", "BASE_SHA", "HEAD_SHA", "BEFORE_SHA", "GITHUB_EVENT_PATH", "GITHUB_ACTIONS")


@pytest.fixture
def ci_repo(repo, tmp_path):
    """A repository holding check.sh and the script, with python3 pointing at this interpreter."""
    if os.name == "nt" or not shutil.which("bash"):
        pytest.skip("check.sh needs bash on Linux")
    (repo / "scripts").mkdir()
    shutil.copy(SCRIPT, repo / "scripts/check_agent_text.py")
    (repo / ".github/ci").mkdir(parents=True)
    shutil.copy(CHECK_SH, repo / ".github/ci/check.sh")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "Add the check")
    shim = tmp_path / "bin"
    shim.mkdir()
    python3 = write(shim / "python3", f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    python3.chmod(0o755)
    return repo, shim


def ci_text(ci_repo, pr=None, **variables):
    """Run the check as the workflow does. PR is the title and the description in the event file."""
    repo, shim = ci_repo
    if pr:
        event = write(shim / "event.json", json.dumps({"pull_request": {"title": pr[0], "body": pr[1]}}))
        variables["GITHUB_EVENT_PATH"] = str(event)
    environment = {name: value for name, value in os.environ.items() if name not in CI_VARIABLES}
    environment["PATH"] = f"{shim}{os.pathsep}{environment.get('PATH', '')}"
    environment.update(variables)
    return subprocess.run(["bash", ".github/ci/check.sh", "text"], cwd=repo, env=environment,
                          capture_output=True, text=True, timeout=60)


def test_ci_checks_the_pull_request_text(ci_repo):
    repo, _ = ci_repo
    base = git(repo, "rev-parse", "HEAD")
    head = commit(repo, "Bump lib\n")
    event = {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": head}
    proc = ci_text(ci_repo, pr=("Bump lib", f"Thanks {MENTION}alice.\r\nDone.\r\n"), **event)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Checked 1 commit messages" in proc.stderr
    proc = ci_text(ci_repo, pr=("Bump lib", "Why: " + chr(0x202E) + "nothing\n"), **event)
    assert proc.returncode == 1
    assert proc.stdout.startswith("pull-request-description:3:6: U+202E ")
    # The log says where a hit is, and never quotes the text. A description can be replaced, a log can't.
    assert "nothing" not in proc.stdout + proc.stderr and "Bump lib" not in proc.stdout + proc.stderr
    proc = ci_text(ci_repo, pr=("Bump lib", None), **event)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_ci_without_the_pull_request_text_is_an_error(ci_repo, tmp_path):
    repo, _ = ci_repo
    base = git(repo, "rev-parse", "HEAD")
    event = {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": commit(repo, "Bump lib\n")}
    broken = write(tmp_path / "broken.json", '{"pull_request": {"title": "Bump lib"}}')
    for variables in ({}, {"GITHUB_EVENT_PATH": str(tmp_path / "missing")}, {"GITHUB_EVENT_PATH": str(broken)}):
        proc = ci_text(ci_repo, **event, **variables)
        assert proc.returncode == 2
        assert "no readable pull request text in GITHUB_EVENT_PATH" in proc.stderr and "Bump lib" not in proc.stderr


@pytest.mark.parametrize("event", ["pull_request", "merge_group"])
def test_ci_reports_every_problem_in_one_run(ci_repo, event):
    repo, _ = ci_repo
    base = git(repo, "rev-parse", "HEAD")
    write(repo / "docs.md", "use " + chr(0x2067) + "this\n")
    git(repo, "add", "docs.md")
    planted = commit(repo, "Tidy\n\nWhy: " + chr(0x202E) + "nothing\n")
    proc = ci_text(ci_repo, EVENT_NAME=event, BASE_SHA=base, HEAD_SHA=planted,
                   pr=("Tidy", "Why: " + chr(0xE0041) + "\n"))
    assert proc.returncode == 1
    assert "docs.md:1:5: U+2067 " in proc.stdout
    assert f"commit {planted[:12]}:3:6: U+202E " in proc.stdout
    # Only a pull_request event carries PR text.
    assert ("pull-request-description:3:6: U+E0041 " in proc.stdout) is (event == "pull_request")


def test_ci_push_checks_the_pushed_commits(ci_repo):
    repo, _ = ci_repo
    before = git(repo, "rev-parse", "HEAD")
    planted = commit(repo, "Tidy\n\nWhy: " + chr(0x202E) + "nothing\n")
    commit(repo, "Clean\n")
    proc = ci_text(ci_repo, EVENT_NAME="push", BEFORE_SHA=before)
    assert proc.returncode == 1
    assert proc.stdout.strip() == f"commit {planted[:12]}:3:6: U+202E RIGHT-TO-LEFT OVERRIDE (bidi control)"
    # A zero or unknown before SHA checks HEAD only.
    proc = ci_text(ci_repo, EVENT_NAME="push", BEFORE_SHA="0" * 40)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Checked 1 commit messages in HEAD^!" in proc.stderr
    head = commit(repo, "Last\n\n" + chr(0x200F) + "\n")
    proc = ci_text(ci_repo, EVENT_NAME="push", BEFORE_SHA="0" * 40)
    assert proc.returncode == 1
    assert proc.stdout.strip().startswith(f"commit {head[:12]}:3:1: U+200F ")


def test_ci_without_a_base_sha_is_an_error_and_still_checks_the_rest(ci_repo):
    repo, _ = ci_repo
    head = git(repo, "rev-parse", "HEAD")
    proc = ci_text(ci_repo, EVENT_NAME="pull_request", HEAD_SHA=head,
                   pr=("Tidy", "Why: " + chr(0x202E) + "\n"))
    assert proc.returncode == 2
    assert "BASE_SHA and HEAD_SHA are required" in proc.stderr
    assert "pull-request-description:3:6: U+202E " in proc.stdout


def test_ci_dispatch_checks_the_tree_only(ci_repo):
    repo, _ = ci_repo
    commit(repo, "Tidy\n\n" + chr(0x202E) + "\n")
    proc = ci_text(ci_repo, EVENT_NAME="workflow_dispatch", pr=("Tidy", chr(0x202E)))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "tracked files" in proc.stderr and "commit messages" not in proc.stderr
