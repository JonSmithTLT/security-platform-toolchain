"""What commands/text_c_words.py makes of the characters of a string or a comment.

Each right answer was written by hand from the rules of C and C++ and of commands/text_form.py.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commands.text_c_words import comment, meaning  # noqa: E402


@pytest.mark.parametrize(("characters", "text"), [
    (r"plain \"quoted\" \\ \'", "plain \"quoted\" \\ '"),
    (r"\a\b\f\n\r\t\v\e\?", "\a\b\f\n\r\t\v\x1b?"),
    (r"\x41\102\0", "AB\0"),
    (r"\1234", "S4"),
    (r"\xc3\xa9 \303\251 \u00e9 \U000000e9", "é é é é"),
    (r"\xffa\377", r"\xffa\377"),
    (r"\xff\xfeé\xfd", r"\xff\xfeé\xfd"),
    (r"\xc3", r"\xc3"),
    (r"\x414", r"\x414"),
    (r"\ud800 \U00110000", r"\ud800 \U00110000"),
    ("%d {} %s", "%d {} %s"),
])
def test_an_escape_is_what_it_means_or_stays_as_it_is_written(characters, text):
    assert meaning([("", characters, False)]) == (text, False)


@pytest.mark.parametrize("characters", [r"\a\b\f\n\r\t\v\e\?\"\\", r"\x41\102", r"\1234", r"\xc3\xa9 \303\251 \u00e9", "a%%b"])
def test_the_compiler_says_the_same(characters, tmp_path):
    if not shutil.which("gcc"):
        pytest.skip("gcc is not installed")
    (tmp_path / "say.c").write_text(f'#include <stdio.h>\nint main(void) {{ fputs("{characters}", stdout); return 0; }}\n')
    subprocess.run(["gcc", "-w", "-o", tmp_path / "say", tmp_path / "say.c"], check=True, timeout=60)
    said = subprocess.run([tmp_path / "say"], capture_output=True, check=True, timeout=10).stdout.decode()
    assert meaning([("", characters, False)])[0] == said


@pytest.mark.parametrize(("prefix", "characters", "text"), [
    ("L", r"\xe9 \x20ac \351", "é € é"),
    ("u", r"\xd83d\xde00 \xd83d", r"😀 \xd83d"),
    ("u", r"\xd83d\xd83d\xde00", r"\xd83d😀"),
    ("u", r"\xdc00\xdc00", r"\xdc00\xdc00"),
    ("u", r"\xd83d\xe000", "\\xd83d\ue000"),
    ("U", r"\x1f600", "😀"),
    ("L", r"\x110000", r"\x110000"),
    ("u8", r"\xc3\xa9", "é"),
])
def test_in_a_wide_string_an_escape_is_a_character(prefix, characters, text):
    assert meaning([(prefix, characters, False)]) == (text, False)


def test_parts_are_one_text_and_a_value_is_in_it():
    assert meaning([("", "%", False), None, ("", " bytes", False)]) == ("%{} bytes", False)
    assert meaning([("", r"\xc3", False), ("", r"\xa9", False)]) == ("é", False)
    assert meaning([("", "a", False), ("L", r"\xe9", False)]) == ("aé", False)
    assert meaning([("", r"\n", True), ("", r"\n", False)]) == ("\\n\n", False)


@pytest.mark.parametrize("parts", [[("", "", False)], [("", r" \n\t", False)], [None, ("", "", False)], [("", " ", False), None]])
def test_only_white_space_and_values_are_nothing_to_read(parts):
    assert meaning(parts)[1]
    assert not meaning([*parts, ("", "{}", False)])[1]


def test_a_comment_is_without_its_signs():
    assert comment("// One. ") == comment("/// One.") == comment("//! One.") == comment("/* One. */") == comment("/** One. */") == "One."
    assert comment("/*\n * One.\n *\n * Two: a * b.\n */") == "One.\n\nTwo: a * b."
    assert comment("//") == comment("/***/") == ""
