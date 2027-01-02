# commands

The programs in the images. Start them through their image, as
[its page](../docs/images/README.md) shows. Each file says what it does in its
first lines.

| Files | Image | What they are |
|---|---|---|
| `native_ci.py`, `native_tools.py`, `native_screen.py`, `compile_db.py` | `native-rocky8` | Build C and C++ code, analyze it, measure coverage, and show it to a person |
| `cores.py` | `native-rocky8`, `qa-native`, `ghidra-reader` | Finds how many CPU cores and how much memory a job may use |
| `fuzz_package.py` | `native-rocky8`, `qa-native` | Pack a fuzz build in one image, and check it in the other |
| `qa_native.py`, `fuzz_cores.py`, `engine_options.py`, `crash_report.py`, `changed_lines.py`, `watch_lines_gdb.py` | `qa-native` | Fuzz a program, sort its crashes |
| `finding_report.py` | `qa-native` | [Judge whether a found bug matters](../docs/tasks/finding-report.md): join it into a verdict and a pasteable report |
| `finding_rules.py` | `qa-native` | [Project rules for findings](../docs/tasks/finding-rules.md): name, rate, or accept-and-quiet a known crash pattern |
| `finding_store.py`, `finding_store.sql` | `qa-native` | [Keep one versioned record per bug](../docs/tasks/finding-store.md), with its history |
| `replay_command.py` | `qa-native`, `qa-protocol`, `scanners`, `native-rocky8`, `ghidra-reader` | Find what a folder is called on the host, and write the command that replays a crash |
| `spt_settings.py` | `native-rocky8`, `qa-native`, `qa-protocol`, `ghidra-reader` | Reads times such as `3d`, and the [`spt.toml`](../docs/tasks/settings.md) of a project |
| `project_lists.py` | none | Reads `[folders]` and `[text]` of `spt.toml`. Used by `spt settings` |
| `text_form.py` | none yet | What a reader of one language hands to the [text check](../images/scanners/text/README.md) |
| `text_c_words.py` | none | What the characters of a string or a comment in C and C++ mean |
| `qa_tools.py` | `qa-native`, `qa-protocol` | What both kinds of fuzzing share |
| `live_screen.py` | `qa-native`, `qa-protocol` | The dashboard of a campaign in a terminal |
| `qa_result.py` | `qa-native`, `qa-protocol` | How far a replay is, and the result of each fuzzing job, in a terminal |
| `qa_protocol.py` and `qa_protocol_*.py` | `qa-protocol` | Fuzz a server over the network, watch it, replay what was found |
| `qa_protocol_target.py`, `qa_protocol_target_line.py`, `qa_protocol_signals.py` | none | Run on your machine: start the server under test, and tell the fuzzer how it does |
| `ghidra_reader/` | `ghidra-reader` | Open a program in Ghidra, answer an agent, export what Ghidra knows. `build.py` builds the image |
| `source_*.py` | `search` | Search source at a commit, and trace where C code reads and changes a field |
| `text_sums.py` | none yet | Which strings of an expression are one text, for the reader of Python and the one of JavaScript |
| `text_python_words.py` | none yet | What the characters of a string in Python mean |
| `search_index.py`, `search_links.py`, `search_text.py` | `search`, `ghidra-reader` | The parts of the search that the SQLite file uses too |
| `search_*.py`, `program_search.py` | `search` | Search Ghidra exports, source and documents together |
| `ghidra_sqlite.py`, `ghidra_sqlite.sql` | `ghidra-reader` | Experimental. Keeps a full Ghidra export in [one SQLite file](../docs/tasks/ghidra-sqlite.md) |
| `answer.py` | `ghidra-reader`, `native-rocky8`, `qa-native`, `qa-protocol`, `search`, `tools-base` | The [one form of every answer](../docs/tasks/answers.md) to a program |
| `job_folder.py` | `native-rocky8`, `qa-native`, `qa-protocol` | Takes the output folder of a job, and moves older results to `earlier` |
| `job_answers.py` | `ghidra-reader`, `native-rocky8`, `qa-native`, `qa-protocol`, `tools-base` | What became of a job, in that form: its result, its gaps and its progress |
| `mcp_http.py` | `search`, `ghidra-reader` | Keep a server for agents running |
| `server_state.py` | `search`, `ghidra-reader` | Log, health and progress of a server for agents |
| `index_owner.py` | `search` | Keeps an index on a network drive to one machine, and says how the server before this one ended |
| `listing_client.py` | none | Reads a long listing from the Ghidra server, page by page. [Guide](../docs/tasks/ghidra-server.md) |
| `file_jobs/` | none | The [file jobs](../docs/tasks/file-jobs.md). `scripts/file_jobs.py` starts them |

The guides in [docs/tasks](../docs/tasks/README.md) say which ones also run
without their image.
