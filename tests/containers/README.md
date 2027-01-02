# Checks in the real images

These start containers and compare the answers with known right ones. CI runs
them when an image or its check changes, and [every night](../../docs/ci.md#nightly-qualification),
except the ones marked "by hand". The workflows in `.github/workflows/` and the
`qualify-*` scripts in `.github/ci/` build the images first and start these
files with the right arguments. The checks of `scanners`, and most of those of
`ghidra-reader`, are in the `qualify-*` scripts themselves.

| File | What it checks |
|---|---|
| `qualify_answers.py` | [One reader](../one_reader.py) reads good, partial, empty, unknown, running and failed answers of every image that it is given, and each is compared with what is really so. Also the exit codes that the guides give |
| `qualify_native.py`, `qualify_native_build.py` | `native-rocky8`: presets, reports, a project's own build, a rebuild without a network |
| `qualify_project_image.py` | [`spt project-image`](../../docs/tasks/project-image.md) takes changed libraries out of another image, and a program built with it uses exactly those. Wrong input is named |
| `qualify_qa.py` | `qa-native` and `qa-protocol`: every planted bug is found, sorted and replayed |
| `qualify_chain.py` | A build goes through `native-rocky8`, `qa-native` and the file jobs, and so does a job of `qa-protocol` |
| `qualify_agents.py` | [The line that lets agents start jobs](../../docs/tasks/agents-allowed.md): each way out of it that was planned for, each job through it, and with `clients` the real Claude Code and Codex, whose sessions have to begin with SPT's note. It needs a user who never used SPT |
| `stand_in_model.py` | Plays the model behind Claude Code and Codex for `qualify_agents.py`, so that no account is needed |
| `qualify_runs.py` | [`spt run`](../../docs/tasks/runs.md): each job with a known right answer, done again from its record, compared, and killed. `twice-*` does each a second time and after three kills, and no earlier result is lost. A copied and a stripped program lead back to their build, and a planted password is in no file |
| `qualify_help.py` | The examples in the help of each command that needs an image, run as they are written in a small project, each with a known right answer. Each `--help` in an image comes within two seconds |
| `qualify_find_fix.py` | [`spt find-fix`](../../docs/tasks/find-fix.md) names the right commit, line and releases in a small project, which it builds at each version |
| `qualify_research_chain.py` | One program goes through build, crash, Ghidra, search and source |
| `qualify_results_site.py` | [A web site](../../examples/results-site/README.md) shows the bugs, the export and the search of one program with planted bugs, and shows them right |
| `qualify_mcp_servers.py` | The always-running search servers: each tool, several clients, a restart |
| `terminal.py` | Part of the checks of the menu: a terminal, and the keys that a person presses |
| `archives_inside.py` | Parts of the checks of the scans in `.github/ci`: archives that a scan can't read, inside one that it opens |
| `mixed_image.py` | Writes a saved image with one plain and one compressed layer, for the two checks of the scans that read images |
| `check_ghidra_login.py` | The hidden password of a Ghidra Server, and that a program of the same user cannot read it without Docker |
| `qualify_menu.py` | [The menu](../../docs/tasks/menu.md) repairs a stopped server, old entries, a wrong token, a taken port and a missing or refused Ghidra login, each with one key. A repair that fails or is stopped leaves what worked. `kill-*` kills each change at ten moments, and the next start brings back what worked |
| `check_newest_revision.py` | A program opens without its revision, before and after somebody saves a newer one |
| `check_shared_reader.py`, `check_stdio_reader.py` | The Ghidra tools, on the always-running server and started by one agent |
| `qualify_file_jobs.py` | The file jobs, in `spt-search` |
| `qualify_frontend_tools.py` | The tools of the frontend image, its package lists and `spt browser-tests` work for many kinds of projects, without a network |
| `layers_once.py` | No file of a folder is in two layers of a saved image, because it then takes its space twice |
| `qualify_frontend.py` | A React app is built and opened in a browser, without a network |
| `qualify_reachability.py` | `spt reachability`: programs that use a small library give each verdict against a known answer: the same crash as the harness, another one, can't tell, none, and code that is not built in. Needs Clang, not an image. By hand |
| `functional-smoke/` | [The scanners and file jobs together](functional-smoke/README.md): `make functional-smoke`, by hand |
| `frontend-npm-smoke.sh` | The packages in the frontend image install and load: `make frontend-npm-smoke`, by hand |
| `trace_bench.py` | Builds and scores the [trace questions](../fixtures/trace-bench/README.md). By hand |
| `every_tool.py`, `local_session.py` | Parts of the checks above: the questions for each search tool, and a client for the Ghidra reader |
| `change_ghidra_package.py` | Makes a Ghidra zip as a team could have packed it, for the check of [`replace-ghidra`](../../docs/tasks/ghidra-replace.md) |
| `CheckTypeFinder.java` | The Ghidra server's search for the functions that use a type gives one result at a time |
| `misread.c` | A program with five functions that Ghidra misreads, for the check of [`check-export`](../../docs/tasks/ghidra-verbose-export.md#see-what-an-export-really-contains) |
| `caught.cc` | A C++ program with code that runs after an exception, which Ghidra does not read, for the same check |
| `read_twice.c` | A program with switches whose number GCC reads twice, so that Ghidra can't follow them, for the check of every case in the C of an export |
| `check_read_twice.py` | Compares each case in the C of that export with the source of `read_twice.c` |
| `check_export_steps.py` | Watches exports from outside: whether each step's name fits the work that it does, what is said of a slow function, and whether the count goes on beside one |
| `slow_decompiler.py` | Stands in for Ghidra's decompiler in that check, to make it slow or fail where the check needs it |
| `switches.c` | A program with five functions that Ghidra ends at a switch, for the check of the [repair](../../docs/tasks/ghidra-verbose-export.md#functions-that-end-at-a-switch) |
| `export_sample.py`, `source_sample.py` | Make the small exports and the Git history that the checks and tests read |
| `__init__.py` | Lets these files and the tests import each other |
