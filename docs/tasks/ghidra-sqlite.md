# Keep a Ghidra export in one SQLite file (experimental)

**Bottom line:** you get one file per program that holds everything the
[full export](ghidra-verbose-export.md) says. Ask it in SQL who calls what, where
a member of a struct is filled, cleared or counted up, and what changed since the
last export. It can write the JSON export back byte for byte.

This is an **experiment beside the JSON export**. `check-export`, `--fill-gaps` and
program search read either one. The tables can still change. Do not build on them yet.

## Make the file

[`export-verbose`](ghidra-verbose-export.md#the-sqlite-file) writes the file at its end, as `export.sqlite` in the folder of the export.
`data.sqlite` in its answer says whether that worked.

For an older export, or to keep one file for [all exports of a program](#see-what-changed), make it yourself.
Run this in a checkout, with Python 3.11 or later and a finished export:

```bash
spt=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)
python3.12 -m commands.ghidra_sqlite save $spt/exports/temperature ~/temperature.sqlite
```

```text
/home/you/temperature.sqlite: 327 added, 0 updated, 0 kept, 0 removed
Nothing is plainly missing, but some of it can't be trusted in full. 16 of 16 functions have C that seems whole.
```

The second line is what [the check of the export](ghidra-verbose-export.md#see-what-an-export-really-contains)
says. The file keeps [the whole answer](#see-what-is-missing-and-what-you-can-trust).

Beside the file, `save` writes its checksum. After you copied both somewhere else, this finds any damage:

```bash
cd ~ && sha256sum -c temperature.sqlite.sha256
```

## Look something up

```bash
python3.12 -m commands.ghidra_sqlite search ~/temperature.sqlite sensor
python3.12 -m commands.ghidra_sqlite show ~/temperature.sqlite main
```

`search` finds words in names, comments, strings and C, best first. `show` prints
the C of a function, or any other record as JSON. It warns if the check found that the C is not whole,
and says if an earlier export had C that could be used.
Any program that opens SQLite works too, such as `sqlite3` or a database browser.

## Ask in SQL

| Question | Query |
|---|---|
| The C of a function | `SELECT c FROM function WHERE name = 'main'` |
| Who calls it | `SELECT caller, site FROM calls WHERE callee = 'sensor_read'` |
| Which tables hold it or which code takes its address, so that it can be called without its name | `SELECT held_by, path FROM held_functions WHERE function = 'sensor_read'` |
| Where a message is, and which function gets it | `SELECT message, function, handed_to, site FROM messages WHERE message LIKE '%no reading%'` |
| Where a counter in a struct goes up or down | `SELECT function, site, delta, sure FROM member_answers WHERE struct = 'lua_State' AND member = 'nCcalls' AND operation = 'add'` |
| Where a struct is filled | `SELECT DISTINCT member, function, sure FROM member_answers WHERE struct = 'CallInfo' AND writes` |
| Where a member is cleared | `SELECT function, site, whole, sure FROM member_answers WHERE struct = 'CallInfo' AND member = 'nresults' AND operation = 'clear'` |
| Who hands a struct to a helper that uses the member | `SELECT function, used_in, site FROM member_uses_through WHERE struct = 'sensor_config' AND member = 'retries'` |
| What a global holds | `SELECT f.path, f.value FROM field f JOIN object o ON o.id = f.object WHERE o.name = 'g_station'` |
| Who uses the constant 0x80 | `SELECT DISTINCT f.name FROM constant c JOIN function f ON f.id = c.function WHERE c.value = 0x80 OR c.unsigned = 0x80` |

`lua_State` and `CallInfo` are structs of the Lua interpreter. The other names are
from the [sample program](../../examples/ghidra-reader/temperature.c).

### Read an answer about a struct

`sure` says why a row is there. Always show it with the answer:

| `sure` | Meaning |
|---|---|
| `typed` | Ghidra gives this pointer the struct |
| `fits` | Ghidra gives no struct, but every use of the pointer is the start and width of a member. Another struct can fit too, above all if `places` is small |
| `offset` | Only this one place agrees. Most of these rows are wrong. Use them as a place to start |

- **`key`, `snapshot` and `rules`** say which function, which export and which version of SPT's rules the row
  is about. Keep them with every claim. Two functions can have the same name.
- **`site`** begins with the name of the overlay, such as `ov1::00401004`, if the function is in one. Two overlays can
  have other code at the same address.
- **`delta`** is NULL if the code adds a value that is not a fixed number.
- **`whole` is 0** if only some bytes of the member are touched.
- **`certain` is 0** if the pointer has several possible targets. Each of them has a row
  with the same `site`.
- **An empty answer is no proof.** Ghidra does not know every pointer. This lists the
  functions with gaps: `SELECT f.name FROM memory_cover m JOIN function f ON f.id = m.function WHERE m.status <> 'complete' OR m.unknown_places`.
- **`add` is found for x86 only**, and so are calls whose target Ghidra does not know. For another processor,
  `operations` in `program` is `not_collected`.
- **`[]` in `path`** stands for every element of an array of structs.
- **Uses through a pointer** have three views. `pointer_uses` has those that touch a global, or can if `certain` is 0.
  `behind_uses` has those of the memory that a pointer in a global leads to. `unplaced_uses` has those at a place where the
  struct has no member.

In a test with half of the types of Lua hidden, 22 of 22 `typed` rows were right, 32 of 49 `fits` rows
and none of 49 `offset` rows.

## See what changed

Each export has a file of its own. To see what changes from one to the next, keep one file outside of them: made with
`save`, or a copy of the first `export.sqlite`. `save` with a newer export of the same program updates it and keeps the old values. `--label` names
what was done in Ghidra in between:

```bash
spt=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)
python3.12 -m commands.ghidra_sqlite save $spt/exports/newer ~/temperature.sqlite --label "agent pass 1"
python3.12 -m commands.ghidra_sqlite changes ~/temperature.sqlite
python3.12 -m commands.ghidra_sqlite changes ~/temperature.sqlite sensor_read
```

The first command ends like this. The numbers are from Lua without symbols, where a script renamed and
typed 211 functions:

```text
243 of these have a new name, type, signature or comment. 534 only follow from that or from the program.
Look at these: 2 replace or drop what a person had set.
Functions that had a real name and have another one now: 1.
```

`changes` lists each of the 243 with its old and new name and who set it (or the signature, if only that changed or a person had set it), such as
`USER_DEFINED -> AI`, and marks the ones that replace what a person had set. With a name or address, it prints every old value of that record as JSON.

> [!WARNING]
> Copy the Ghidra project before a person or an agent makes many changes in it. SPT keeps the old values
> but does not write them into Ghidra. A mistake must be corrected there, or the next export brings it back.

- A function that had a real name and has another one now is counted apart, because two people, or a person and an
  agent, can have the same mark. An export from before `name_source` does not say who gave the old name, and the output says so.
- SPT says what changed. It can't tell a wrong name that sounds right.
- Some agent tools save their names as `USER_DEFINED`, as a person does. Only the label tells them apart then.
- The newer export comes from [the Ghidra project](ghidra-verbose-export.md#export-a-program-that-you-or-an-agent-marked-up) that
  was marked up, or from a new revision on a [Ghidra Server](ghidra-verbose-export.md#export-a-saved-program-from-a-ghidra-server).

`save` refuses an export that would take something away: another program or build, fewer kinds of
record, an older export, one that failed to list the uses of globals, or one whose analysis was cut short or left out. Save that one to a file of its own. A program with another path in its Ghidra
project can be a second copy, so `save` refuses it too. If you only moved it there, add `--moved`.

If a function loses its usable C with a newer export, for example because the time ran out, the old C stays.
`SELECT * FROM kept_c` lists these functions, and `changes FILE KEY` prints the old record. Program search
says so too, with the old C in the field `earlier.c`.

## Which export an answer is about

`snapshot` in `program` is the SHA-256 of the manifest. It names one export. `check-export` gives it as
`source.snapshot`, and program search in the evidence and in the list of collections.

A folder can hold two exports: a gap fill gives new JSON, and the step that writes `export.sqlite` can fail after
it, for example on a full disk. SPT compares the checksums, not the dates:

| In the folder | What the readers use |
|---|---|
| Only the JSON, or only the file | That one |
| Both, with the same checksum | The JSON. If some of it is missing, the file |
| Both, but the file cannot be read, for example because another program locks it | The JSON. `check-export` says that it could not read the file, and `--fill-gaps` changes nothing and asks you to try again |
| Both, and the file never held the JSON's export | The JSON, because it came later. `check-export` says that the file is older |
| Both, and the file held the JSON's export before | The file |
| Both, but `manifest.json` is cut or damaged | The file. If `checkpoint.json` does not show that the JSON is the same export, `check-export` says that it can be newer |
| The file, and a gap fill that did not end | The file. `check-export` says that a run did not end |

`check-export` also reads the file alone, wherever it lies: `check-export FILE`. To fill the gaps of an export whose JSON
is gone, put `export.sqlite` and the `project` folder of the export in one folder, and run
[`--fill-gaps`](ghidra-verbose-export.md#fill-the-gaps-of-an-export) on it. It writes the JSON back first, also if only
some of it is missing. If the file has a newer export than the JSON, it refuses, because filling the older one would undo the newer one.

## Damage

SQLite's own check does not notice a changed value. `save` therefore reads every line back and compares it with the
manifest before the new file takes its place, and `check-export` does so again. It also checks the manifest, the history and the
checksum beside the file. Only that checksum covers the tables that are made from the lines. A program that
opens the file for writing can change it too. Another `save` of the same export then makes these tables and the
checksum again. It keeps the history, and says from then on that nobody can prove it.

## See what is missing and what you can trust

`save` runs the same check as `check-export` and stores what it says. The
[grades and verdicts](ghidra-verbose-export.md#see-what-an-export-really-contains) are the same:

| Question | Query |
|---|---|
| Is anything missing | `SELECT verdict, headline FROM program` |
| What the check found, and how often | `SELECT level, count, text FROM finding` |
| Which functions have C that is not whole, largest first | `SELECT f.name, t.grade, t.size, t.reasons FROM trust t JOIN function f ON f.id = t.function WHERE t.grade <> 'good' ORDER BY t.size DESC` |
| What timed out or failed, and why | `SELECT * FROM gap` |
| Which functions Ghidra did not find | `SELECT printf('%08x', address), size FROM not_found` |
| Which fields are filled, empty or failed | `SELECT * FROM field_fill` |

- A function without a row in `trust` was not judged, such as one of another library. `good` means that
  the check found nothing missing.
- If the check itself fails, `verdict` is `not_checked` and `trust` is empty. The next `save` tries again.
- A `save` of the same export only checks the file, and keeps the answer that is there. To check it again with a
  newer SPT, delete the file and make it again. That also deletes its history.

## The tables

[`ghidra_sqlite.sql`](../../commands/ghidra_sqlite.sql) has every table and view with its columns and
what they mean. The rules that matter most:

- **`record` holds each line of the export as it was written**, compressed. All other tables are made from it, so a
  field that no table knows is not lost. `show` prints it.
- **Use the views**, such as `calls` and `member_answers`. The tables below them change first.
- `id` is only good within one file. `key`, such as `function:00101196`, is the same in every export of the same
  binary. To cite a record, keep the row of `citation`: it also names the export.
- An address is a whole number: write `0x101196`. From 2^63 up it is negative. `space` is empty for the
  memory of the program.
- `target` says why a link is empty: `not_exported`, `no_record`, or `unknown` to Ghidra.

## Use it from another database

A site that uses SQLite can attach the file and join its own tables with it. `digest`
says which records are new since the last time. Compare `c` as well before you
redo something costly, such as a vector: a record also changes when one of its
callers gets another name. `mine` is the site's own table here:

```sql
ATTACH 'temperature.sqlite' AS export;
SELECT r.key FROM export.record r JOIN export.function f USING (id)
  LEFT JOIN mine m ON m.key = r.key
  WHERE m.digest IS NOT r.digest AND m.c IS NOT f.c;
```

Check `PRAGMA user_version` first. It is 4 for the tables of this page. `save` takes the history over from a file with 3. SQLite 3.26 of Rocky Linux 8 and
3.45 read the file. `words`, the table of the word search, needs FTS5.

## Get the JSON back

```bash
python3.12 -m commands.ghidra_sqlite json ~/temperature.sqlite ~/temperature-json
```

The folder has the manifest, the records and the derived files. The command
compares each file with the checksum in the manifest. The checkpoint is there too, if the file has it. Logs, the
heartbeat and the history are not.

## Updates and stops

An update writes a new file, `temperature.sqlite.new`, and then puts it in the place of
the old one. A stop or a kill at any moment leaves the old file or the new one, whole. This
needs room for a second file. A program that has the file open keeps the old one until it opens it again.

Close the file first in programs that write to it. What they write after the update can break the new
file, and `save` can't see every program that has the file open. If it sees one, it refuses.

## What it costs

The work uses one core. No real program of the size in the last row was tried:

| Program | Functions | JSON export | SQLite file | Time to make it | Memory |
|---|---|---|---|---|---|
| libjq | 916 | 18 MB | 12 MB | 3 s | 73 MB |
| Bash | 3,015 | 124 MB | 60 MB | 16 s | 206 MB |
| libcrypto | 11,256 | 265 MB | 154 MB | 36 s | 411 MB |
| Made from four copies of libcrypto | 44,604 | 1,059 MB | 600 MB | 164 s | 856 MB |

An update takes as long as a new file, because every table is made again. The history of the update
above took 1.6 MB. In the file of 44,604 functions, the questions above about calls, messages, constants and gaps took
less than 0.2 s each.

## Limits

- The file is made from a finished JSON export, which stays beside it. The exporter does not update a file elsewhere. `save` does.
- It does not hold Ghidra's analysis. A function that timed out can only be
  exported again from the Ghidra project.
- The [search server](program-search.md) does not read it yet.
- One file holds one program.
- "Can this input reach that function" has no answer here. `calls` shows only the calls that Ghidra knows.
