# Text in source code

One file for each language with every form of a string that the language has, and the right answer for each.

| Where | What it is |
|---|---|
| `source/` | The planted files. Each is a program that prints its own strings, and `{}` for every value in them |
| `expected.py` | The right answers, written by hand: lines, text, kind and what uses it, in order, and how much is only counted |
| `prove.py` | Runs the planted files with GCC, G++, Python, Node, TypeScript and Bash, and compares what they print with the answers |
| `run/` | What the planted files print with |

`tests/test_text_fixtures.py` runs the proof. `tests/test_text_languages.py` compares each reader of
SPT with the answers, exactly and in order, also after a mistake at the end of the file.

After a change to a planted file, correct `expected.py` by hand and run
`python3.12 tests/fixtures/text/prove.py`. Never copy an answer from a program of SPT.
