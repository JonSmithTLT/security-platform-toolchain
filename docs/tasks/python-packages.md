# Which Python package of the search image to use for what

**Bottom line:** the image [`spt-search`](../images/search.md) has Python 3.12 with the packages below, so your own small
scripts can use them without internet.

In the folder with your `MY_SCRIPT.py`:

```bash
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" \
    registry.internal/security-platform/spt-search:latest python3 MY_SCRIPT.py
```

If the script calls an API, leave out `--network none`.

The names are those of [`core-python.in`](../../requirements/py312/core-python.in), and the versions those of its
[lockfile](../../requirements/py312/core-python.lock). [A check](../contributing/documentation.md#when-a-package-changes)
compares them. To install the wheels elsewhere, [fetch them](offline-search-image.md#on-a-connected-host).

| Package | Version | Use it for | Good to know |
|---|---|---|---|
| `jsonschema` | 4.26.0 | Checking JSON against a schema, such as SPT's own answers | To turn data into Python objects, take `pydantic` |
| `pydantic` | 2.14.4 | Checking data and getting typed objects, such as from an API | It turns `"3"` into 3 unless you ask for `strict` |
| `attrs` | 26.1.0 | Short classes for data of your own | Python's `dataclasses` is enough without checks |
| `pyyaml` | 6.0.5 | Reading and writing YAML | Use `safe_load`. Comments are lost when you write the file again |
| `tomli` | 2.5.0 | Reading TOML | Python 3.12 has the same as `tomllib`. Neither can write |
| `python-dotenv` | 1.2.4 | Reading a `.env` file | |
| `requests` | 2.34.2 | Calling an API from a script | |
| `httpx` | 0.29.0 | The same, also with `async` | It follows a redirect only with `follow_redirects=True` |
| `urllib3` | 2.8.1 | The layer below `requests`, such as for its `Retry` | Take `requests` first |
| `certifi` | 2026.11.20 | The list of public certificate authorities | It does not know the authority of an internal site. For that, give `requests` the file of your own authority: `verify="MY_CA.pem"` |
| `idna` | 3.22 | Domain names with other letters, such as `münchen.de` | `requests` does it by itself |
| `charset-normalizer` | 3.5.3 | Guessing the encoding of a text file | A guess: a short text can come out wrong |
| `tenacity` | 9.2.1 | Trying again after a failure, with a wait between | |
| `typer` | 0.29.5 | A command line made from the types of a function | |
| `click` | 8.5.1 | A command line with more control | For two or three options, Python's `argparse` is enough |
| `rich` | 15.0.0 | Color, tables and progress bars in a terminal | |
| `tabulate` | 0.10.0 | A plain table, such as for Markdown | For a terminal, `rich` does more |
| `structlog` | 26.1.0 | Logs with fields, for a program to read | It writes JSON only with `JSONRenderer` in `structlog.configure`. For a person's log, Python's `logging` is enough |
| `jinja2` | 3.1.6 | Filling in a template, such as an HTML report | Set `autoescape=True` for HTML. It is off by default |
| `python-dateutil` | 4.0.0 | Reading dates in many forms, such as `27 Dec 2026` | It reads `01/02/2026` as 2 January, unless you set `dayfirst=True`. `datetime.fromisoformat` reads the ISO form |
| `packaging` | 26.4 | Comparing versions, such as 1.9 and 1.10 | |
| `typing-extensions` | 4.16.0 | Type hints of newer Python versions | |
| `six` | 1.17.0 | Old code that also runs on Python 2 | Not for new code |
| `mcp` | 1.30.0 | Writing an MCP server that gives an agent tools | SPT's own servers use it |

The other packages of the lockfile are there because these need them. Your script can break if it uses one directly
and it goes away.

There is no `pandas`, `numpy` or database driver. Python's own `sqlite3` and `csv` work.
Scapy and boofuzz are in the image [`spt-qa-protocol`](../images/qa-protocol.md).
