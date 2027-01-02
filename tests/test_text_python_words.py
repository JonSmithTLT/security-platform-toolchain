"""What commands/text_python_words.py makes of the characters between two quotes. Each right answer was written by hand."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commands.text_python_words import joined, meaning  # noqa: E402


@pytest.mark.parametrize(("source", "wanted"), [
    (r"a\tb\\n\"", 'a\tb\\n"'),
    ("a\\\nb", "ab"),
    (r"\x41\101\u0041\U00000041\N{LATIN CAPITAL LETTER A}", "AAAAA"),
    (r"\xe9\351", "éé"),
    (r"\d\x4\u12\N{NO SUCH}\U00110000\ud83d\ude00", r"\d\x4\u12\N{NO SUCH}\U00110000\ud83d\ude00"),
])
def test_what_an_escape_means(source, wanted):
    assert joined([meaning(source)]) == (wanted, False)


@pytest.mark.parametrize(("sources", "wanted"), [
    ([r"\xc3\xa9\303\251"], "éé"),
    ([r"\xc3", r"\xa9"], "é"),
    ([r"\xC3 \377é"], r"\xC3 \377é"),
    ([r"\xff\xf0\x9f\x98\x80\xfe"], r"\xff😀\xfe"),
    ([r"\u00e9\N{DIGIT ONE}\x41"], r"\u00e9\N{DIGIT ONE}A"),
])
def test_bytes_are_characters_where_they_can_be(sources, wanted):
    assert joined([meaning(source, is_bytes=True) for source in sources]) == (wanted, False)


def test_the_signs_of_a_value_are_written_twice_in_an_f_string():
    assert joined([meaning("{{a}}{{", formatted=True), None, meaning(r"\N{DIGIT ONE}\{{", formatted=True)]) == ("{a}{{}1\\{", False)


def test_only_values_and_white_space_are_nothing_to_read():
    assert joined([None, meaning(r" \n"), None]) == ("{} \n{}", True)
    assert joined([meaning("")]) == ("", True)
    assert joined([meaning("{}")]) == ("{}", False)
