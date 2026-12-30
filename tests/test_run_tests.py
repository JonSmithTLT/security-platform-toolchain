"""How .github/ci/run_tests.py divides the test files, and that a fault in one is never lost."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github/ci"))

import run_tests  # noqa: E402


@pytest.mark.parametrize("parts", [1, 2, 3, 7])
def test_every_file_is_in_one_part(parts):
    files = [(size * size % 97, f"tests/test_{size}.py") for size in range(50)]
    shares = [run_tests.share(files, part, parts) for part in range(1, parts + 1)]
    assert sorted(name for names in shares for name in names) == sorted(name for _, name in files)
    assert max(map(len, shares)) - min(map(len, shares)) <= 1
    # The order in which the files were found changes nothing, or two machines could both leave one out.
    assert shares == [run_tests.share(files[::-1], part, parts) for part in range(1, parts + 1)]


FILES = {
    "test_good.py": "def test_one(tmp_path): assert tmp_path.is_dir()\n",
    "test_left_out.py": "import pytest\npytest.skip('not here', allow_module_level=True)\n",
    "test_wrong.py": "def test_two(): assert 1 == 2\n",
    "test_broken.py": "import a_module_that_nobody_has\n",
    "test_killed.py": "import os\ndef test_three(): os.kill(os.getpid(), 9)\n",
}


@pytest.mark.parametrize("names, code, failed", [
    (["test_good.py", "test_left_out.py"], 0, None),
    (["test_good.py", "test_wrong.py"], 1, "tests/test_wrong.py"),
    (["test_good.py", "test_broken.py"], 1, "tests/test_broken.py"),
    (["test_good.py", "test_killed.py"], 1, "tests/test_killed.py"),
    ([], 1, None),
])
def test_one_file_that_fails_fails_the_run(tmp_path, monkeypatch, capfd, names, code, failed):
    (tmp_path / "tests/deeper").mkdir(parents=True)
    for number, name in enumerate(names):
        (tmp_path / ("tests/deeper" if number == 0 else "tests") / name).write_text(FILES[name])
    monkeypatch.setattr(run_tests, "ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["run_tests.py", "--at-once", "2"])
    assert run_tests.main() == code
    said = capfd.readouterr().out
    assert (f"FAILED: {failed}" in said) if failed else ("FAILED" not in said)
    assert ("Skipped as a whole: tests/test_left_out.py" in said) == ("test_left_out.py" in names)


def test_the_tests_can_be_stopped_when_the_run_is_in_the_background(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / ".github/ci").mkdir(parents=True)
    shutil.copy(run_tests.__file__, tmp_path / ".github/ci")
    (tmp_path / "tests/test_it.py").write_text(
        "import signal\ndef test_it():\n    assert signal.getsignal(signal.SIGINT) == signal.default_int_handler\n"
        # Who starts it with nohup wants it to outlive the terminal, and its tests too.
        "    assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN\n")
    line = "trap '' INT HUP; exec \"$0\" \"$1\""
    done = subprocess.run(["bash", "-c", line, sys.executable, tmp_path / ".github/ci/run_tests.py"], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout


@pytest.mark.parametrize("value", ["0/3", "4/3", "3", "1/3/5", "a/b"])
def test_a_part_that_does_not_exist_is_refused(value, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["run_tests.py", "--part", value])
    with pytest.raises(SystemExit):
        run_tests.main()
