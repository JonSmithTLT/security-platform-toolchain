# Keep a Ghidra export in one SQLite file (experimental)

**Bottom line:** you get one file per program that holds everything the
[full export](ghidra-verbose-export.md) says, in plain tables. Ask it questions
in SQL, let a site attach it to its own database, and update it in seconds
after a newer export. It can write the JSON export back byte for byte.

This is an **experiment beside the JSON export**, which stays as it is. The tables
can still change. Do not build on them yet.

## Make the file

Run this in a checkout, with Python 3.12 and a finished export:

```bash
python3.12 -m commands.ghidra_sqlite save ~/spt-exports/temperature ~/temperature.sqlite
```

```text
/home/you/temperature.sqlite: 327 added, 0 updated, 0 kept, 0 removed
```

Run the same command with a newer export of the program to update the file. Only
the records that differ are written again.

## Look something up

```bash
python3.12 -m commands.ghidra_sqlite search ~/temperature.sqlite sensor
python3.12 -m commands.ghidra_sqlite show ~/temperature.sqlite main
```

`search` finds words in names, comments, strings and C, best first. `show` prints
the C of a function, or any other record as JSON. Any program that opens SQLite
works too, such as `sqlite3` or a database browser.

## Ask in SQL

| Question | Query |
|---|---|
| The C of a function | `SELECT c FROM function WHERE name = 'main'` |
| Who calls it | `SELECT DISTINCT f.name FROM call c JOIN function f ON f.id = c.record WHERE c.target = '00101000'` |
| Who uses the constant 0x80 | `SELECT DISTINCT f.name FROM constant c JOIN function f ON f.id = c.record WHERE c.signed = 128` |
| Who writes a field of a global | `SELECT DISTINCT function_name FROM global_access WHERE path = 'net.port' AND access_kind IN ('write', 'rmw')` |
| Who writes at offset 112 of a struct that comes as a parameter | `SELECT f.name, m.instruction FROM memory_access m JOIN function f ON f.id = m.record WHERE m.kind = 'write' AND m.base_kind = 'parameter' AND m.offset = 112` |
| Which functions are the most complex | `SELECT name, cyclomatic_complexity FROM function ORDER BY 2 DESC LIMIT 20` |
| What is missing, and why | `SELECT * FROM gap` |

## The tables

| Table | One row for each |
|---|---|
| `export` | The file has one: program, digest, Ghidra version, and `manifest` with the whole manifest |
| `record` | Record of any kind: `kind`, `key`, `name`, `address`, `status`, `digest` |
| `function`, `data_type`, `string`, `global`, `global_fields`, `memory` | Record of that kind, with a column for each field. `id` is the `id` in `record` |
| `instruction`, `call`, `caller`, `imported_call`, `variable`, `constant`, `comment`, `function_range`, `function_string`, `data_reference` | Item of a function |
| `memory_access`, `memory_address` | Read or write of a function through a pointer or global, and address that it hands on |
| `member`, `enum_value` | Member of a struct, value of an enum |
| `field`, `field_name` | Field of a global, and each of its names. A union gives a field several |
| `reference` | Use of a string or a global |
| `global_access`, `pointer_access` | Row of the [derived files](ghidra-verbose-export.md#fields-of-global-structs) |
| `gap` | Record that timed out or failed, and function without C |
| `words` | Text for a word search with `MATCH`. `rowid` is the `id` |

- In a table of items, `record` is the `id` of the function or other record, and
  `n` is the place in the list.
- `key` is the `id` that the export gives, such as `function:00101000`. It is the same
  in every export of the same binary. In a new build, addresses move, and so do the keys.
- `bytes` columns hold the bytes, not hex text. Lists inside of a row are JSON.
- A whole number of 2^63 or more is text, because SQLite has no such number.
- NULL means that the export says null, or that it does not have the field. In the
  few columns where the export can do both, an empty text is the null. An empty
  list, such as no `tags`, is NULL.
- `rest` holds, as JSON, what a column cannot: a field of a later version of the
  export, or a line with a number that Java writes in another way, such as `1.0E-5`.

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

SQLite 3.26 of Rocky Linux 8, 3.45 and 3.55 read the file. Older ones were not tried. `gap`
needs the JSON functions of SQLite, and `words` needs FTS5.

## Get the JSON back

```bash
python3.12 -m commands.ghidra_sqlite json ~/temperature.sqlite ~/temperature-json
```

The folder has the manifest, the records and the derived files. The command
compares each file with the checksum in the manifest. Logs, the checkpoint and the
heartbeat are not in it.

## Updates and stops

An update writes a copy, `temperature.sqlite.new`, and then puts it in the place of
the file. A stop or a kill at any moment leaves the old file or the new one, whole, and a program
that reads the old one is not disturbed. This needs room for a second copy. A
program that has the file open keeps the old one until it opens it again.

## What it costs

Measured on exports of three programs without debug data. The work uses one core.
No real program of the size in the last row was tried:

| Program | Functions | JSON export | SQLite file | Time to make it | Memory |
|---|---|---|---|---|---|
| libjq | 916 | 18 MB | 12 MB | 3 s | 47 MB |
| Bash | 3,015 | 124 MB | 75 MB | 20 s | 108 MB |
| libcrypto | 11,256 | 265 MB | 170 MB | 47 s | 219 MB |
| Made from four copies of libcrypto | 44,604 | 1,059 MB | 674 MB | 167 s | 310 MB |

| Update of the libcrypto file | Time |
|---|---|
| Nothing changed | 2 s |
| 1,125 functions changed | 6 s |
| 6 functions changed, and the rows on the use of globals | 9 s |

A small program with a very large typed global can need more room than its
JSON: 3.7 MB instead of 2.5 MB in one test, because its lines with decimal numbers are kept as they are.

The same questions to the export of 44,604 functions, with `sqlite3` and with
`rg` and `jq` on the JSON. Both gave the same answers. "First" is with nothing
of the files in memory, "again" is right after that:

| Question | SQL first | SQL again | JSON first | JSON again |
|---|---|---|---|---|
| Who calls one function | 27 ms | 3 ms | 652 ms | 90 ms |
| Who uses the constant 0x80 | 619 ms | 9 ms | 4.3 s | 3.9 s |
| Which functions have a complexity over 50 | 2.3 s | 26 ms | 5.0 s | 4.9 s |
| Which functions with over 500 instructions call one function | 300 ms | 7 ms | 1.9 s | 1.3 s |
| Regular expression in the C | 1.5 s | 82 ms | 676 ms | 172 ms |

`rg` is faster only for a first look through all the text. `REGEXP` works in the
`sqlite3` program that was used, but SQLite itself does not bring it to other programs.

An update hashes every record and writes the ones that changed. If a row on the use of globals
changed, all of those rows are written again.

## Limits

- The file is made from a finished JSON export. The exporter does not write it.
- It does not hold Ghidra's analysis. A function that timed out can only be
  exported again from the Ghidra project.
- The [search server](program-search.md) does not read it yet.
- One file holds one program.
