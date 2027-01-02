# Search programs, source and documents together

`spt-search` finds code and text in three places at once: the programs that you
exported in full from Ghidra, your Git repositories, and a folder with text
documents. Each result also shows what it connects to in the other places, such
as the source of a decompiled function and the documents that name it, and back.
Agents search with three tools. A dashboard or a script can send the same
questions over HTTP, from the command line or from Python. Neither needs Ghidra
to be running.

It is a keyword search. It finds words, parts of names, numbers and addresses,
not meanings.

## Add a program

1. [Set up the servers](mcp-servers.md) once. The setup makes the folder
   `exports` in [SPT's folder](../images/README.md#where-your-files-go), or takes yours with `--exports`.
2. [Export the program](ghidra-verbose-export.md) with `export-verbose`, into a
   folder of its own in there.

That is all. The server looks for finished exports every 15 seconds and indexes
them one after another. An export that is still running, or still being copied, is
not indexed until it is complete.

Export all kinds of record, which is the default. The index holds functions, data
types, strings and globals. Keep the export if you can: a new index is made from
it, and only the export has the memory, the fields of the globals and the
`derived` files. The search itself does not read it again.

| You export | What the index does |
|---|---|
| A later revision of the same program on a Ghidra Server | Replaces the program. Only records that differ are written again. |
| An earlier revision | Skips it. |
| The same or a later revision with fewer kinds, such as only strings | Skips it with `EXPORT_NARROWER`, which `collection_status` shows, and keeps what it has. To use it anyway, take the program out with `remove`, then import this export by name with `/v1/import`. |
| The same revision, but Ghidra's analysis was cut short or left out | Skips it with `EXPORT_LESS_ANALYZED` in the same way, if the index holds an export with more of the analysis. An export that is also older gets `EXPORT_OLDER`. |
| The same revision with the whole analysis, after one that was cut short | Replaces the program, also if that export is the older one. |
| The same revision with more kinds | Replaces the program, also if that export is the older one. |
| Only memory | Skips it with `EXPORT_NOTHING`. |
| A local binary that was built again | Adds another program. Its name ends with the first 12 digits of the binary's SHA-256. |
| A damaged export | Changes nothing and reports the job as failed. It tries again twice, five minutes apart. An export with a part that is missing or too short stays under `unfinished`. |
| An export in the exports folder itself | Not used, and named `.` under `unreadable`. Give each export a folder of its own. |

## Add source and documents

| You have | What to do | What the index holds |
|---|---|---|
| Git repositories | Nothing. The setup gave the server your projects folder. | The commit that is checked out, with submodules that are there. `search` on the server adds your uncommitted edits, or reads [another branch](mcp-servers.md#search-a-branch-or-your-edits). C and C++ files are cut into functions, types, macros and variables. Other files are cut into pieces of up to 60 lines. |
| Text documents | Put them in `documents` in SPT's folder, or give your folder to the setup with `--documents`. Folders in it are fine. | Markdown, RST, HTML, AsciiDoc and plain text, cut at their headings, and JSON, YAML, CSV, XML and other text. A row of an HTML table is one line, and a [merged cell](#tables-in-html) stands in each row and column that it covers. |

The server looks every 15 seconds. After a new commit or an edited document it
reads only the files that changed. A repository or document that you delete
leaves the index too. An empty folder looks like a drive that is not there, so the last ones stay, with a warning, until you
take them out with `remove`. PDF and Word files are not read, and `collection_status`
counts what it leaves out, by the ending of the name. A file that takes longer than 20 seconds to read, or
that has more than 20,000 parts, is left out and named there. So is a file without text for a
person, such as a saved web page that only a script fills. No build or header is
needed to read C.

### Tables in HTML

A table where two rows share the code `0x5a` is in the index like this:

```text
 | Code | State | Meaning
 | 0x5a | warm | drifting
 | 0x5a | cold | frostbitten
```

- The other rows show the first 200 characters of a merged cell, and `…` after them.
- A cell over more than 50 columns stands there once, because that only means the whole width.
- Values from above can add as many characters to a file as it has, and 50,000 more. After that, rows have `…` in
  place of these values. The same limit holds for cells that cover several columns.
- A row keeps the lines of the file if it has a heading, `<pre>` or another table in a cell, or if it has line
  breaks and more than 2,000 characters. A merged cell from above then has a line of its own.

## What agents see

| Tool | Answer |
|---|---|
| `collection_status` | The programs, repositories and documents with their revision, digest or commit, what is missing from each, and imports that run or failed. `check` says in one headline how much of each can be relied on |
| `search` | The best records from each side in turn, with where they are, up to three lines that match, and up to three links |
| `get_evidence` | One record: the decompiled C with its strings, the names of its callers and callees with how often they call and up to five links, or the lines of the file. `omitted` names every other field, such as constants, parameters and instructions, and `field` reads one of them, or every call site in `callers`. The error for a wrong `field` has the right names in `choices` |

What a query finds:

| Query | Finds |
|---|---|
| `readSensorValue` | That name first, then the code that mentions it |
| `sensor value` | Both words anywhere, also inside `readSensorValue` |
| `ensorVal` | Names that contain it |
| `calib*` | Words that begin with it |
| `"sensor lost"` | The words next to each other |
| `0x1f40` or `8000` | The constant, however Ghidra shows it |
| `0x101120` | The record at this address, or the function around it. Write a short address with `0x` |

Every word must match. If no record has them all, records with some of them
come back, and `matched` says `any_word`. If some have every word, only those are shown. With three words or
more, `nearly` then says on the last page how many others lack just one word, and which one. Search again without it to see
them. `collection`, `kind` and `field` narrow a
search. A field that is not in the answer is named in `omitted` and can
be read with `field`, a long one in parts. For the next page, send the arguments in `next`.

`status` and `gaps` say how much an answer can be relied on, as in [every answer of SPT](answers.md):

| Code in `gaps` | Meaning |
|---|---|
| `NOT_INDEXED_YET`, `FIRST_LOOK_RUNNING` | The server still reads something, so ask again later. If what it reads has not moved for a minute, the gap says for how long |
| `EXPORT_STOPPED` | The run that made or filled an export ended before its end, or gave no sign for 10 minutes, or for three heartbeats if you set a longer `--heartbeat-interval`. Waiting does not help. Run the same command again with [`--resume`](ghidra-verbose-export.md#stop-and-resume). If its folder has a folder `gaps`, give [`--fill-gaps`](ghidra-verbose-export.md#fill-the-gaps-of-an-export) and no program. The clock of a network drive can be wrong by minutes, and then this comes too early or late |
| `FOLDERS_NOT_CHECKED` | Whether the folders hold something that cannot be indexed is not known. A drive can be slow, or the command line looked at the index of a server |
| `IMPORT_FAILED`, `EXPORT_REFUSED` | An export was not used, because it is damaged, has nothing to search, or the index has more of that program |
| `EXPORT_UNFINISHED`, `EXPORT_UNREADABLE`, `EXPORT_TOO_DEEP`, `REPOSITORY_NOT_READABLE`, `PROJECTS_UNAVAILABLE`, `TOO_MANY_FOLDERS` | Something in the folders cannot be indexed |
| `COLLECTION_NOT_WHOLE` | Something of a collection is missing, such as functions that Ghidra did not finish, or a file that is too large or that SPT could not read |
| `COLLECTION_IN_DOUBT` | A collection has files that nobody could look into, such as PDF, archives and damaged files, or code that can't be trusted in full. In `collection_status` it stands for every file of a kind that search does not read |
| `FILES_NOT_READ` | Files of other kinds, such as `config.h.in`, have the words in their name or text, or a word that no record has. `at` names up to five. Open them yourself |
| `EXPORTS_MAY_BE_AWAY` | In `collection_status`, and in a search for programs that found nothing: the folder for exports is empty and the index has no program. The folder may be away, or its drive came after the server started |
| `FOLDER_MISSING`, `FOLDER_SILENT`, `LOOK_FAILED`, `INDEXER_DOWN`, `INDEXER_STUCK`, `LAST_LOOK_OLD`, `JOBS_UNAVAILABLE` | The server has a problem. The index can be old |
| `TOO_MANY_HITS` | More records match than the pages can list, so narrow the search |
| `FUNCTION_NOT_DETECTED` | The program has a function at this address that Ghidra did not find |
| `NOT_CHECKED` | Nobody checked the whole export of this program, see below |
| `LINKS_LEFT_OUT` | The links took too long |
| `NAMES_LEFT_OUT` | Names that only contain the text took too long to look for, so some hits can be missing. Ask again: that is faster |
| `C_MISSING`, `C_UNUSABLE`, `C_PARTIAL`, `C_IN_DOUBT`, `RECORD_CUT`, `MEMORY_USES_MISSING`, `TYPES_LEFT_OUT`, `FUNCTION_NOT_EXPORTED` | Only in the evidence: this function can't be relied on in full, and `trust` says why |
| `C_FROM_EARLIER_EXPORT` | Only in the evidence: the field `earlier.c` is from an older export than the one that `source` names |
| `RECORD_NOT_EXPORTED` | Only in the evidence: Ghidra did not finish this data type, string or global |
| `NOT_JUDGED` | Only in the evidence: the record lacks what is needed to judge its C |

A search that finds nothing is `empty` only if none of these stands in the way, and `unknown`
otherwise. Search cuts no files of unknown kinds into records, but it knows their words. Of binary data it knows the runs of three or more ASCII characters. So a repository
with such files gives `empty` if none of them has a word that you asked for. PDF, Office files, archives and other packed data except keys
stand in the way, unless you ask for a `kind` of source. So does a document of an unknown kind that changed in the last ten
minutes. Of pictures, sound, fonts and hidden files in the documents folder only the name counts. With a large program, `unknown` is the usual answer. Search in one `collection` or `kind`, and only what belongs to it counts. With the full name of a
collection, the question is about it as it is in the index: an export that is not finished could be a newer one of the same
program, and is not named then. With a part of a name, everything counts that has this part in its name, and
every export whose program cannot be read.
`collection_status` says for each one what is missing.

A function whose C is blank, cut, missing or in doubt has `trust`, in the search and in the
evidence. It says why the C can't be relied on, what of the record is `still_usable`,
such as the instructions, and what to do to `try_again`. Without `trust`, the check
found nothing against the C, but it can still be wrong. With the grade `good`, the C seems
whole and `text` says what to look out for. Code that Ghidra did not read after a call that
seems never to return is only named in the evidence.
[What the grades mean](ghidra-verbose-export.md#see-what-an-export-really-contains).
If a newer export lost the C that an earlier one had, the evidence has `earlier_c`, and the field `earlier.c` has the old C.
A search for an address where the program has a function that Ghidra did not find says so
with the gap `FUNCTION_NOT_DETECTED`, and `not_found_by_ghidra` has its size. A program that an older version indexed gets the full check when
it is imported again. Until then each function is judged alone, so one that ends too early
is not noticed. The search and the evidence say that with the gap `NOT_CHECKED`.

An export can lie in the exports folder as its JSON files, as its [`export.sqlite`](ghidra-sqlite.md) alone, or as both.
`snapshot` in the evidence and in `collection_status` names the export that the index has: the SHA-256 of its manifest.

Decompiled code is Ghidra's reading of the binary, and a name can be a person's
guess. Cite the program, its revision and the address, or the repository, its
commit, the file and the line.

## Links and how sure they are

| From | To | Because |
|---|---|---|
| Function in a program | Function in source, and back | The same name, and strings, calls or numbers in common |
| Function that Ghidra calls `FUN_...` | Function in source, and back | A check such as `assert()` in it that names its file, line or function. Rare strings, numbers and calls in common, and who calls it |
| Data type | `struct`, `union` or `enum` in source, and back | The same name, and the names of the members |
| Global | Variable in source, and back | The same name |
| String in a program | The source or document that has the same text, and back | The text |
| Any of these | A part of a document, and back | The document names it, or has its address |

Every link has `because`, which gives the reasons, and one of three levels in `certainty`:

| Level | Meaning |
|---|---|
| `strong` | Two independent things agree, such as the name and a string. Or a text of at least 8 characters is the same, and nothing else there has it. Or a document names it and is in the same repository. |
| `likely` | One thing says so, and nothing else fits as well. |
| `possible` | Something else fits as well, or something speaks against it, or only numbers speak for it. Check it before you use it. |

**Checks name functions.** `assert(x)` and its relatives leave the text `x`, the file, the line and often the function's name in a
program, also without debug symbols. If the source in the index has that check at that line, the link can be `strong`. If the line is
more than a few lines away, the source is another version, and the link is at most `likely`. Some projects leave no function name, and
another version can have the same check in another function. So then the line counts only if the checks before and behind it are on the
lines of this source too. Otherwise such a check gives `possible`.

**Small functions disappear in others.** The compiler can build a function into the ones that call it, with its checks and
texts, and the linker can then remove the function itself. So a link is only sure if the search finds a reason against those callers: they have their names
in the program, their own checks or texts are in another function of it, or a function calls this one that would not call them. Otherwise the link
is `possible`, and `because` says why. Only callers that are compiled together with it count: those in its own file or in one that
includes it, and all of them if the program shows signs of link-time optimization.

**Numbers alone are not enough.** A link that rests only on numbers that both functions contain is `possible`, however many they are.
A long table, such as that of a generated parser, shares many numbers with functions that have nothing to do with it. The price is
that code known only by its numbers, such as MD5 or a checksum, is `possible` too, and then sometimes the function next to it.
A caller, a called function or a text that also fits can still make the link `likely`.

A function without a name also gets the documents that name its likely source.
Such a link has `through`, and is only as sure as its weakest step. The place of a
document is the line that names the function, not the heading above it.

If the index has two versions of a project, the one that has more of the program's
texts comes first. The same function in the other one is one level less sure, and `because` names the better one.
If two versions have the function in the same form, both stay as sure as they are.
A repository that has hardly any of the program's texts, and none that the closest one lacks, gives no link
that rests only on a number or on calls to a library. This needs a program with 20 texts or more, and one
repository that it comes from. Without that, check such a link yourself.

Links are worked out when you ask, so they always fit what the index holds now.
They do not prove that a program was built from the commit in the index. If
the two differ in age, names still match while lines and strings can differ.

How well this works was measured on 23 programs without any names, built from 17 C and C++ projects, such as nginx, curl, OpenSSH and
SQLite. The index had the exact source of all of them and of one more. The real source of their 21,409 functions is known:

| Links to source | Right | Wrong |
|---|---|---|
| `strong` | 85 | 0 |
| `likely` | 2,310 | 22 |

So about 1 in 100 `likely` links is wrong: look at `because` and at the code before you rely on one. Of the 22, 6 led to a repository that the
program does not come from, most of them because of many numbers and one ordinary text such as `out of memory`. The rule about numbers
came from 17 of these programs. The other six were tried only afterwards, and there 10 of 692 sure links were wrong.

With the source of another release in the index, 51 of 1,712 sure links of 20 of these programs led to a function with another name, all
of them `likely`. Some of those functions were only renamed.

About nine in ten functions of such a program have no sure link. For one in six of those, the right one is among the possible ones. It depends
on the program: of Mosquitto's broker, which has many checks, 28% have a sure link, and of SQLite's shell 2%.

## Use it from a dashboard

Send a JSON `POST` with the token of the setup, from the same machine.

```bash
header="Authorization: $(jq -r .Authorization ~/.config/spt-mcp/headers.json)"
curl --noproxy '*' -H "$header" -H 'Content-Type: application/json' \
    -d '{"query": "sensor value", "limit": 5}' http://127.0.0.1:8803/v1/search
```

| Path | Body | `data` |
|---|---|---|
| `/v1/import` | `{"export": "folder"}`, below the exports folder | A job. The same export always has the same job, so a repeated request does no work twice. A failed one is tried again. |
| `/v1/job` | `{"job": "..."}` | `state` is `queued`, `running`, `done`, `skipped` or `failed`. While it waits or runs, `status` is `running` and `progress` counts the records. If it failed or was skipped, `status` is `error` and `error` says why. After a finished import, `gaps` says what the collection lacks |
| `/v1/status` | `{}` | The same as `collection_status` |
| `/v1/search` | `query`, and optional `collection`, `kind`, `field`, `limit`, `cursor` | The same hits as `search`, with the reasons of each link |
| `/v1/evidence` | `evidence`, and optional `field`, `offset` | One record with every field and all links. Only what is too long is left out and named in `omitted` |

Every answer has the [same seven keys](answers.md), also when the server refuses the
request, such as one with a wrong token (`401`).
`/v1/import` is optional, because new exports are found anyway. It tells the
dashboard which job to watch. It does not start the export: that is still
`export-verbose`.

## Use it without a server

The command and the module need only Python 3.12 with SQLite, from a checkout.
They keep an index of their own in `~/.local/share/spt-search`.

```bash
spt=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)
python3.12 -m commands.program_search import $spt/exports/temperature
python3.12 -m commands.program_search import-files --projects ~/code --documents ~/notes
python3.12 -m commands.program_search search 'sensor value' --limit 5
python3.12 -m commands.program_search evidence 'temperature@0123456789ab#0123456789abcdef'
```

The command prints [an answer](answers.md). For the next page, give every key of its `next` as an option,
such as `--query=... --limit=5 --cursor=...`. The module gives Python the plain result, without
the seven keys. It is for code inside SPT and [can change](answers.md#what-stays-the-same):

```python
from commands import search_index
result = search_index.search("index.sqlite", "sensor value", kind="function")
```

`remove` takes a program out. In the server's index it stays out until you
export it again, or import it by name with `/v1/import`. An update of the server
that changes how it chooses between exports brings such a program back once, if
its export is still there. A repository comes back with its next commit. An import of the same
program that failed a moment ago is still tried again. If `remove` answers
`INDEX_BUSY`, wait for the running import.

To make the index again, delete the files `index.sqlite*` in
`~/.config/spt-mcp/index`. The server notices when it has finished the imports
that already wait. Only programs whose export is still in the exports folder
come back, also those that you took out with `remove`. So copy the index first if you
deleted exports. To put back a copy of the
index, stop the server, replace the files and start the server again before you
change the index with the command.

```bash
cd ~/.config/spt-mcp
docker compose exec search python3 -m commands.program_search \
    --index /index/index.sqlite remove 'temperature@0123456789ab'
```

## Limits

- The index has only what the export has. Functions that Ghidra did not finish
  in time are found by name only, and `collection_status` counts them.
- A function without symbols is called `FUN_...`. Search for its strings,
  constants and calls.
- Ghidra often does not list a text with terminal colors or letters outside ASCII as a string. Then the export does not have it, or only a
  part of it, and a search for it is `empty`. [`find_string`](ghidra-research.md#find_string) also looks at the bytes of the program.
- Exports can lie up to four folders deep. A deeper one is not indexed by
  itself. `collection_status` names it under `too_deep`, and `/v1/import` takes it by name. Links to folders are not followed.
- An export with a single record of more than 256 MiB is refused.
- One revision of each server program is kept.
- One program at a time is indexed. Searches go on meanwhile.
- The C reader works without a build. It does not expand macros, so a function
  that a macro makes is found by its text only, and of two versions under `#if`
  both are there.
- C++ classes and templates are cut roughly: a method in a class is part of the class.
- A file over 4 MiB is left out and counted. A repository can have up to a million files.
  On 4 cores, all of PostgreSQL was indexed in 1 minute with an index of 0.1 GB, and the
  Linux kernel in 28 minutes with 4.8 GB. While it is indexed, it needs that space twice.
- To search with a regular expression, use [source search](mcp-servers.md).
- A branch, an old commit or uncommitted work is read when somebody asks for it. The index keeps only the files that differ from
  the commit that is checked out, for the last 20 versions of each repository. A branch that differs in many hundred files takes
  10 seconds or more the first time, and then as long as any search. After you check out something else, versions are read again.
- A string, number or call that more than 30 records share gives no link.
- Links take at most 4 seconds of a search. After that the answer has the gap `LINKS_LEFT_OUT`, and
  the evidence of a hit still has its links.
- A document that uses an ordinary word such as `save` as a name gives only a possible link.
