"""The hidden-text check. Planted characters are made with chr(), never stored in the repository."""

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


def test_untracked_files_and_unset_text_attributes_are_skipped(repo):
    write(repo / "scratch.md", chr(0x202E) + "\n")
    (repo / "bundle.tar").write_bytes(b"\x00\xff" + chr(0x202E).encode("utf-8"))
    write(repo / ".gitattributes", "*.tar -text\n")
    git(repo, "add", "bundle.tar", ".gitattributes")
    proc = check(cwd=repo)
    assert proc.returncode == 0, proc.stdout
    assert "Checked 3 tracked path names and 2 tracked files" in proc.stderr


@pytest.mark.parametrize("skipped", [False, True], ids=["text", "unset-text"])
def test_a_hidden_character_in_a_file_name_fails(repo, skipped):
    # The name is checked even when the content is skipped.
    name = "report" + chr(0x202E) + "fdp.sh"
    write(repo / name, "echo ok\n")
    if skipped:
        write(repo / ".gitattributes", "*.sh -text\n")
    git(repo, "add", "-A")
    proc = check(cwd=repo)
    assert proc.returncode == 1
    assert "file name column 7: U+202E" in proc.stdout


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
