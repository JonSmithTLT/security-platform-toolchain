# Keep the findings in a store

A found bug is worth keeping. The store holds one record per bug, keeps every
verdict it ever had, and serves it in [the one answer form](answers.md). It is
where [`finding-report`](finding-report.md) records live between runs, so a
search, an agent or a dashboard can read them.

One row per bug, not per crash. Several crash inputs can belong to one bug, and
one crash key can turn out to be two bugs, so the store never joins or splits by
itself: a person does that. The store is private by default.

## Make a store

```
python3 commands/finding_store.py init STORE.db
```

A SQLite file (SQLite 3.26, the Rocky Linux 8 version). Its layout is in
`commands/finding_store.sql`: a `finding` row per bug, a `crash_key` table of
hints, and the history pair `finding_run` + `change`, the same shape the
[Ghidra export history](ghidra-sqlite.md) uses.

## Put a record in

```
python3 commands/finding_store.py put STORE.db RECORD.json \
    [--who NAME] [--why TEXT] [--label TEXT] [--crash-key sptCrashKey/v1:VALUE ...]
```

`RECORD.json` is an `spt.finding/1` from `finding-report`. `--who` and `--why`
are kept with the change. Without `--who`, it is your user name on this machine. If the bug is already there, its record is updated and
the old one is kept whole in the history, so no verdict is lost. The crash key
carried in the record (crash_report writes it as `sptCrashKey/v1`) is linked
automatically; `--crash-key` only adds more, each as `VERSION:VALUE`. A crash key
links that crash to this bug — a hint for later, never a merge. If a crash key
is already held by a different bug, `put` leaves it there and reports the clash,
because moving it is a person's call (a merge).

## Read it back

```
python3 commands/finding_store.py get STORE.db KEY
python3 commands/finding_store.py list STORE.db [--haste emergency|soon|normal|none] [--since CURSOR]
python3 commands/finding_store.py history STORE.db KEY
python3 commands/finding_store.py match STORE.db --crash-key sptCrashKey/v1:VALUE
```

## Keep a copy in step

A site that keeps its own copy of the findings pulls only what is new. Every
`list` answer carries a `cursor` — the change log's run number, one per write.
Save it, and pass it back as `--since CURSOR` next time to get only the
findings that changed after that point: new bugs, changed verdicts, and merges.
A `--since` list also returns a merged-away key, with the key it went into in
`merged_into`, so the copy learns a bug was folded into another instead of just
seeing it disappear. The cursor advances by one per write, so two writes in the
same second can never hide a change behind a shared timestamp.

A site can read the store while SPT writes to it, but in SQLite's default
journal mode a held lock makes the other side wait. A write waits for open
reads to finish and fails with "database is locked" if that outlasts its
timeout; a read waits the same way while a write commits. So a site should run
these commands and not read the file itself, because the tables are
[experimental](answers.md#what-stays-the-same). They wait thirty seconds for the
lock. Serving the findings over the search server at `/v1/finding` is a later addition.

| Exit code | Meaning |
|---|---|
| 0 | An answer, also when nothing was found |
| 1 | No answer. `error` says why, see below |
| 2 | The command is wrong |

| `error.code` | Meaning |
|---|---|
| `NO_STORE` | There is no file with this name. `init` makes one |
| `STORE_BUSY` | Another program was writing for longer than thirty seconds. Ask the same again |
| `STORE_FAILED` | The file is not a store, or it cannot be read or written |
| `NO_SUCH_FINDING` | Nobody saved this key |
| `NOT_A_RECORD` | The file for `put` is not a record of `finding-report`. Nothing was saved |
| `CANNOT_MERGE_INTO_SELF` | Both keys are the same |
| `INVALID_ARGUMENTS` | A number is too large, or a text is not UTF-8 |

Every command answers in the [one form](answers.md): `data_schema`
`spt.finding/1` for one record, `spt.finding-list/1` for the list, sorted most
urgent first, `spt.finding-history/1` for the log and `spt.finding-match/1` for
a crash-key match. The record's "not known" items travel as the answer's gaps,
so a reader never mistakes a gap for safety.

```json
{"schema": "spt.answer/1", "data_schema": "spt.finding/1", "status": "partial"}
```

`match` says which bug a crash key points at (`data_schema`
`spt.finding-match/1`), and **always** carries a gap saying the key is only a
hint. `finding` is the bug's key, or `null` when no bug holds that crash key;
read the whole record with `get`:

```
--- match ---
{"data_schema": "spt.finding-match/1",
 "data": {"finding": "KEY", "crash_key": {"version": "sptCrashKey/v1", "value": "VALUE"}},
 "gaps": [{"code": "CRASH_KEY_IS_A_HINT", "message": "A crash key is a hint, ..."}]}
```

## Join or split by hand

```
python3 commands/finding_store.py merge STORE.db SOURCE_KEY --into KEY [--who NAME] [--why TEXT]
```

Merge points the source bug's crash keys at the kept bug and writes a `merged`
line in the history with the source's last record. The source key is kept as a
redirect, not removed: `get` and `history` on it answer with the kept bug and a
`MERGED_INTO` gap, so a site that saved the old key still resolves it instead of
seeing "no finding". `list` leaves the redirect out. A fresh `put` on the old
key brings it back as its own bug. There is no automatic dedup: the crash key is
a hint, and a person decides.

The tables of the store are [experimental](answers.md#what-stays-the-same). A store made by an older
build is upgraded in place the first time this command opens it, adding only
what is missing and never rewriting data.

Several jobs can write to one store at once. A writer waits for the lock rather
than failing with "database is locked", so a batch of triage jobs can all record
their findings into the same store without getting in each other's way.

## What this is not

- It does not find bugs or score them; that is `finding-report`.
- It keeps no copy of the crash inputs or logs; the record points at those.
- Opening a finding to others, and serving it over HTTP at `/v1/finding`, build
  on this store and are wired where the search server runs.
