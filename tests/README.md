# tests

`make check` runs what fits in about two minutes, and is meant for before a push.
`make test` runs everything here that needs no image. First install the
packages of `.github/ci/requirements.txt`, as [CI checks](../docs/ci.md#reproduce-locally)
shows. It takes several minutes. One file runs alone with
`python3.12 -m pytest tests/test_compile_db.py`.

| Where | What it is |
|---|---|
| `test_*.py`, `test_*.cjs` | The tests, one file for each program or rule |
| `containers/` | [Checks that run in the real images](containers/README.md) |
| `regression/` | [Gives each version of SPT the same questions](regression/README.md) and compares the stored answers |
| `lived-in/` | [Takes a release through an invented, messy workplace](lived-in/README.md), as a new user would |
| `fixtures/` | Inputs and recorded answers with a known right result. Most folders say in their `README.md` how the answers were made |
| `normalizer_fixtures.py` | Compares converted scanner reports with saved ones: `make test-normalizers` |
| `commands.toml`, `help/` | The list of every command that a person types, and a program that reads the options of one without starting it. `test_command_help.py` uses both |
| `client_stand_ins.py` | Programs that act as Claude Code and Codex for a setup |
| `conftest.py` | What several tests share |
| `answers.py` | Compares an answer with [the form that it promises](../schemas/answers/) |
| `one_reader.py` | Reads every answer of every product, and knows none of them. It was written from [the guide](../docs/tasks/answers.md) alone, and `answers.py` reads each answer with it too |
| `jobs.py` | Reads the reports and heartbeats of jobs, and compares them with that form |
| `version_currency_responses.json` | Saved answers of the package sites, for `test_version_currency.py` |
