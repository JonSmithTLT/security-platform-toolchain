"""The finding store: one versioned record per bug, kept with its history, served in the one answer form.

One row per bug, not per crash. A record is an spt.finding/1 (commands/finding_report.py). The crash key
is only a hint for offering a new crash to the right record; merge and split are person-driven, never an
automatic dedup. Every write is a run with who did it and why, and the old record is kept whole, so no
verdict is ever lost. The store is private by default; a person opens a finding.

    python3 finding_store.py init  STORE.db
    python3 finding_store.py put   STORE.db RECORD.json --who NAME [--why TEXT] [--label TEXT] [--crash-key V:VALUE ...]
    python3 finding_store.py get   STORE.db KEY
    python3 finding_store.py list  STORE.db [--haste emergency|soon|normal|none] [--since CURSOR]
    python3 finding_store.py history STORE.db KEY
    python3 finding_store.py match STORE.db --crash-key V:VALUE
    python3 finding_store.py merge STORE.db SOURCE_KEY --into KEY --who NAME [--why TEXT]

Each reading command prints an spt.answer/1 (data_schema spt.finding/1 for one record, spt.finding-list/1
for a list, spt.finding-history/1 for the log, spt.finding-match/1 for a crash-key match). This is what a
server returns at /v1/finding.

The tables are EXPERIMENTAL and can change in any version. The answers keep the promise in docs/tasks/answers.md.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import answer  # noqa: E402
import command_help  # noqa: E402
import finding_report  # noqa: E402

FINDING = "spt.finding/1"
LIST = "spt.finding-list/1"
HISTORY = "spt.finding-history/1"
MATCH = "spt.finding-match/1"
STORE = "spt.finding-store/1"
STORE_VERSION = 2
SCHEMA_SQL = Path(__file__).with_name("finding_store.sql")
# How long a writer waits for the lock before it gives up (milliseconds). Several jobs can write findings at
# once, so a writer should WAIT, not fail at once with "database is locked". A test can lower this to make the
# give-up path quick. (Verified on SQLite 3.26, Rocky 8.)
BUSY_TIMEOUT_MS = 30000
# Most urgent first, for listing and sorting.
HASTE_ORDER = {"emergency": 0, "soon": 1, "normal": 2, "none": 3}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- open

def connect(path: str, *, create: bool = False) -> sqlite3.Connection:
    exists = Path(path).exists()
    if not exists and not create:
        raise FileNotFoundError(path)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    # Set the busy timeout explicitly rather than lean on Python connect()'s implicit 5 s default, so many
    # concurrent jobs get room to wait. Read BUSY_TIMEOUT_MS at call time so a test can lower it.
    conn.execute(f"PRAGMA busy_timeout = {int(BUSY_TIMEOUT_MS)}")
    if create and not exists:
        conn.executescript(SCHEMA_SQL.read_text(encoding="utf-8"))
        conn.execute("INSERT INTO store (version, created) VALUES (?, ?)", (STORE_VERSION, _now()))
        conn.commit()
    else:
        _migrate(conn)
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Bring an existing store up to date. The format is experimental, so this only adds what is missing;
    it never rewrites data. v1 had no `merged_into` column."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(finding)")}
    if "merged_into" not in columns:
        conn.execute("ALTER TABLE finding ADD COLUMN merged_into TEXT")
        conn.commit()
    if "accepted" not in columns:
        conn.execute("ALTER TABLE finding ADD COLUMN accepted INTEGER NOT NULL DEFAULT 0")
        conn.commit()


# --------------------------------------------------------------------------- write

def put(conn: sqlite3.Connection, record: dict[str, Any], *, who: str,
        why: str | None = None, label: str | None = None,
        crash_keys: list[tuple[str, str]] | None = None) -> tuple[str, list[dict[str, Any]]]:
    """Insert or update a finding. Keeps the old record in `change`, with the verdict before and after.

    Returns the key and a list of crash keys that already point at a different finding: those are left as
    they are, because moving a crash key is a person's call (a merge), not something a put does silently."""
    key = record["key"]
    now = _now()
    row = conn.execute("SELECT record, haste, created FROM finding WHERE key = ?", (key,)).fetchone()
    old_record = row["record"] if row else None
    old_haste = row["haste"] if row else None
    new_haste = record["so_what"]["haste"]
    created = row["created"] if row else now

    run = conn.execute("INSERT INTO finding_run (at, who, why, label) VALUES (?, ?, ?, ?)",
                       (now, who, why, label)).lastrowid
    # A project rule can mark a finding accepted and quiet (finding-rules.toml). The flag is indexed so a
    # site can filter or collapse on it; the rule, reason and who/since/until live in the record itself.
    accepted = 1 if (record.get("project") or {}).get("accepted") else 0
    conn.execute(
        "INSERT INTO finding (key, title, haste, bad, easy, where_, kind, private, accepted, created, updated, record) "
        "VALUES (?,?,?,?,?,?,?,COALESCE((SELECT private FROM finding WHERE key=?),1),?,?,?,?) "
        # A fresh put reactivates a finding that had been merged away, so clear merged_into.
        "ON CONFLICT(key) DO UPDATE SET title=excluded.title, haste=excluded.haste, bad=excluded.bad, "
        "easy=excluded.easy, where_=excluded.where_, kind=excluded.kind, accepted=excluded.accepted, "
        "updated=excluded.updated, record=excluded.record, merged_into=NULL",
        (key, record["what"]["title"], new_haste, record["scores"]["bad"]["score"], record["scores"]["easy"]["score"],
         record["triage"]["what"]["where"], record["what"]["kind"], key, accepted, created, now,
         json.dumps(record, separators=(",", ":"))))
    conn.execute(
        "INSERT INTO change (run, key, what, old_haste, new_haste, old) VALUES (?,?,?,?,?,?)",
        (run, key, "added" if old_record is None else "changed", old_haste, new_haste, old_record))
    # Always link the record's own crash key (from finding_report), so `match` finds it even when the
    # caller passed no --crash-key. Explicit --crash-key values add to it; duplicates are dropped.
    keys = list(crash_keys or [])
    own = (record.get("what") or {}).get("crash_key") or {}
    if own.get("version") and own.get("value") and (own["version"], own["value"]) not in keys:
        keys.append((own["version"], own["value"]))
    conflicts: list[dict[str, Any]] = []
    for version, value in keys:
        held = conn.execute("SELECT finding FROM crash_key WHERE version = ? AND value = ?",
                            (version, value)).fetchone()
        if held is None:
            conn.execute("INSERT INTO crash_key (version, value, finding) VALUES (?,?,?)", (version, value, key))
        elif held["finding"] != key:
            conflicts.append({"version": version, "value": value, "held_by": held["finding"]})
    conn.commit()
    return key, conflicts


def merge(conn: sqlite3.Connection, source_key: str, into_key: str, *, who: str, why: str | None = None) -> None:
    """Point the source's crash keys at `into`, keep the source's last record in history, and leave the source
    row as a redirect to `into` (so a saved key still resolves, never "no finding"). A person's call, never
    automatic."""
    if source_key == into_key:
        raise ValueError(source_key)
    row = conn.execute("SELECT record FROM finding WHERE key = ?", (source_key,)).fetchone()
    if row is None:
        raise KeyError(source_key)
    if conn.execute("SELECT 1 FROM finding WHERE key = ?", (into_key,)).fetchone() is None:
        raise KeyError(into_key)
    now = _now()
    run = conn.execute("INSERT INTO finding_run (at, who, why, label) VALUES (?,?,?,?)",
                       (now, who, why, f"merge {source_key} into {into_key}")).lastrowid
    conn.execute("UPDATE crash_key SET finding = ? WHERE finding = ?", (into_key, source_key))
    conn.execute("INSERT INTO change (run, key, what, old_haste, new_haste, old) VALUES (?,?,?,?,?,?)",
                 (run, source_key, "merged", None, None, row["record"]))
    # Record the merge on the surviving finding too, and bump its updated time, so its own history shows it.
    conn.execute("INSERT INTO change (run, key, what, old_haste, new_haste, old) VALUES (?,?,?,?,?,?)",
                 (run, into_key, "changed", None, None, None))
    conn.execute("UPDATE finding SET updated = ? WHERE key = ?", (now, into_key))
    # Keep the source row as a redirect, not a delete, so get/history still answer with the new key.
    conn.execute("UPDATE finding SET merged_into = ?, updated = ? WHERE key = ?", (into_key, now, source_key))
    conn.commit()


def _redirect(conn: sqlite3.Connection, key: str, seen: set[str] | None = None) -> str:
    """Follow a chain of merges to the key that now holds the bug. Stops on a cycle (returns the last key)."""
    seen = seen or set()
    while key not in seen:
        seen.add(key)
        row = conn.execute("SELECT merged_into FROM finding WHERE key = ?", (key,)).fetchone()
        if row is None or row["merged_into"] is None:
            return key
        key = row["merged_into"]
    return key


def _merged_gap(from_key: str, into_key: str) -> dict[str, Any]:
    return answer.gap("MERGED_INTO", f"Finding {from_key} was merged into {into_key}; answering with {into_key}.",
                      at=[into_key])


# --------------------------------------------------------------------------- read

def _no_such(data_schema: str, key: str) -> dict[str, Any]:
    return answer.failed(data_schema, "NO_SUCH_FINDING", f"no finding with key {key}", retry=answer.NO)


def get(conn: sqlite3.Connection, key: str) -> dict[str, Any]:
    row = conn.execute("SELECT record, merged_into FROM finding WHERE key = ?", (key,)).fetchone()
    if row is None:
        return _no_such(FINDING, key)
    if row["merged_into"] is not None:
        # The bug was merged away: answer with the finding it now lives in, and say so in a gap, so a site
        # that saved this key sees the live verdict instead of "no finding".
        into_key = _redirect(conn, key)
        into = conn.execute("SELECT record FROM finding WHERE key = ?", (into_key,)).fetchone()
        if into is None:
            return _no_such(FINDING, into_key)
        record = json.loads(into["record"])
        return answer.found(FINDING, record, gaps=[_merged_gap(key, into_key), *record.get("not_known", [])])
    record = json.loads(row["record"])
    gaps = record.get("not_known", [])
    return answer.found(FINDING, record, gaps=gaps)


def list_findings(conn: sqlite3.Connection, *, haste: str | None = None,
                  since: int | None = None, accepted: bool | None = None) -> dict[str, Any]:
    """List the findings, most urgent first. With `since`, list only the findings that changed after that
    cursor — for a site that keeps its own copy and pulls new work. The cursor is the change log's run number
    (finding_run.id): one per write, so no two writes share it and a tie can never hide a change. The answer
    carries `cursor`, the number to pass as `since` next time. A `since` list includes merged-away keys too,
    each with its `merged_into`, so a site learns a bug was folded into another instead of just seeing it
    vanish. A plain list (no `since`) leaves merged keys out, since they are redirects, not live bugs."""
    cursor = conn.execute("SELECT COALESCE(MAX(id), 0) FROM finding_run").fetchone()[0]
    cols = "key, title, haste, bad, easy, where_, kind, accepted, updated, merged_into"
    args: list[Any] = []
    accept_clause = ""
    if accepted is not None:
        accept_clause = " AND accepted = ?"
    if since is None:
        sql = f"SELECT {cols} FROM finding WHERE merged_into IS NULL"
        if haste:
            sql += " AND haste = ?"
            args.append(haste)
        if accepted is not None:
            sql += accept_clause
            args.append(1 if accepted else 0)
        rows = conn.execute(sql, args).fetchall()
    else:
        # Everything touched by a run after the cursor: new findings, changed verdicts, and merges (both the
        # source, now a redirect, and the finding it went into). Merged keys are kept in this view.
        sql = (f"SELECT {cols} FROM finding WHERE key IN "
               "(SELECT DISTINCT key FROM change WHERE run > ?)")
        args.append(since)
        if haste:
            sql += " AND haste = ?"
            args.append(haste)
        if accepted is not None:
            sql += accept_clause
            args.append(1 if accepted else 0)
        rows = conn.execute(sql, args).fetchall()
    # Most urgent first; within one haste band, most recently updated first.
    rows = sorted(rows, key=lambda r: r["updated"], reverse=True)
    rows = sorted(rows, key=lambda r: HASTE_ORDER.get(r["haste"], 9))
    findings = [{"key": r["key"], "title": r["title"], "haste": r["haste"],
                 "bad": r["bad"], "easy": r["easy"], "where": r["where_"], "kind": r["kind"],
                 "accepted": bool(r["accepted"]), "updated": r["updated"], "merged_into": r["merged_into"]} for r in rows]
    return answer.found(LIST, {"findings": findings, "count": len(findings), "cursor": cursor},
                        anything=bool(findings))


def history(conn: sqlite3.Connection, key: str) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT c.what, c.old_haste, c.new_haste, r.at, r.who, r.why, r.label "
        "FROM change c JOIN finding_run r ON r.id = c.run WHERE c.key = ? ORDER BY r.id",
        (key,)).fetchall()
    if not rows:
        return _no_such(HISTORY, key)
    changes = [{"what": r["what"], "from": r["old_haste"], "to": r["new_haste"],
                "at": r["at"], "who": r["who"], "why": r["why"], "label": r["label"]} for r in rows]
    # If this key was merged away, say which key now holds the bug, so the history points forward too.
    merged = conn.execute("SELECT merged_into FROM finding WHERE key = ?", (key,)).fetchone()
    gaps = [_merged_gap(key, _redirect(conn, key))] if merged and merged["merged_into"] is not None else []
    return answer.found(HISTORY, {"key": key, "changes": changes, "count": len(changes)}, gaps=gaps)


def match(conn: sqlite3.Connection, version: str, value: str) -> dict[str, Any]:
    """Which finding a crash key points at. A hint, so it always carries a gap saying so."""
    row = conn.execute("SELECT finding FROM crash_key WHERE version = ? AND value = ?", (version, value)).fetchone()
    hint = answer.gap("CRASH_KEY_IS_A_HINT",
                      "A crash key is a hint, not proof that two crashes are one bug. A person merges or splits.")
    if row is None:
        return answer.found(MATCH, {"crash_key": {"version": version, "value": value}, "finding": None},
                            gaps=[hint], anything=False)
    return answer.found(MATCH, {"crash_key": {"version": version, "value": value}, "finding": row["finding"]},
                        gaps=[hint])


# --------------------------------------------------------------------------- cli

def _crash_key(text: str) -> tuple[str, str]:
    version, sep, value = text.partition(":")
    if not sep:
        raise argparse.ArgumentTypeError(f"{text!r} is no crash key. It is VERSION:VALUE, as in the finding")
    return version, value


def _user() -> str:
    """Who stores something when nobody says it: the user of this machine. A container can have one without a name."""
    try:
        return getpass.getuser()
    except (KeyError, OSError):   # Python 3.12 and 3.13.
        return f"user {os.getuid()}"


def _tell(reply: dict[str, Any]) -> int:
    print(json.dumps(reply))
    return 1 if reply["status"] == answer.ERROR else 0


GUIDE = "docs/tasks/finding-store.md"


def _options() -> answer.Parser:
    me = command_help.typed()
    parser = answer.Parser(
        prog=me, description="Keeps one record for each bug, with its whole history, in a file on this machine.", guide=GUIDE,
        then="Make a record of a crash with finding_report.py build, and put it in.",
        calls=[(f"{me} init store.db", "Make the store, once"), (f"{me} put store.db record.json", "Keep what finding_report.py wrote about a bug, or update it"),
               (f"{me} list store.db", "All bugs, the most urgent first"), (f"{me} get store.db KEY", "All about one bug. KEY is a key of the list")],
        parts={"Keep": ["init", "put", "merge"], "Look": ["list", "get", "history", "match"]})
    sub = parser.add_subparsers(dest="cmd", required=True)

    def command(name: str, what: str, call: str, then: str | None = None) -> command_help.Parser:
        made = sub.add_parser(name, help=what, calls=[(f"{me} {name} store.db{' ' * bool(call)}{call}", what[:1].upper() + what[1:])], guide=GUIDE, then=then)
        made.add_argument("db", metavar="STORE.db", help="the file of the store")
        return made

    command("init", "make a new, empty store", "", "Put a record in: put STORE.db RECORD.json")
    p_put = command("put", "keep the record of a bug, or update it", "record.json", "See it in the list: list STORE.db")
    p_put.add_argument("record", metavar="RECORD.json", help="a record that finding_report.py build wrote")
    p_put.add_argument("--who", help="who stores it (default: your user name on this machine)")
    p_put.add_argument("--why", metavar="TEXT", help="why it is stored or changed, for the history")
    p_put.add_argument("--label", metavar="TEXT", help="a name for this change, for the history")
    p_put.add_argument("--crash-key", action="append", type=_crash_key, default=[], dest="crash_keys", metavar="VERSION:VALUE",
                       help="another crash that is this bug; the key in the record is taken by itself. Can be given again")
    for name, what in (("get", "show all about one bug"), ("history", "show each change of one bug, with who did it and why")):
        sp = command(name, what, "KEY", "The list has the keys: list STORE.db")
        sp.add_argument("key", help="the key of the bug, as the list has it")
    p_list = command("list", "list the bugs, the most urgent first", "", "Open one: get STORE.db KEY")
    p_list.add_argument("--haste", choices=list(HASTE_ORDER), help="only those of this urgency (default: all)")
    p_list.add_argument("--since", type=int, metavar="CURSOR",
                        help="only bugs that changed after this cursor, which an earlier list gave; also names those "
                             "that were merged into another (default: all)")
    p_list.add_argument("--accepted", dest="accepted", action="store_const", const=True, default=None,
                        help="only those that a rule of the project accepted")
    p_list.add_argument("--not-accepted", dest="accepted", action="store_const", const=False,
                        help="only those that no rule accepted")
    p_match = command("match", "find the bug that a crash belongs to", "--crash-key sptCrashKey/v1:VALUE", "Open it: get STORE.db KEY")
    p_match.add_argument("--crash-key", required=True, type=_crash_key, dest="crash_key", metavar="VERSION:VALUE",
                         help="the key of the crash, as the job that found it wrote it")
    p_merge = command("merge", "say that two records are the same bug", "OLD_KEY --into KEY", "Both histories stay: history STORE.db KEY")
    p_merge.add_argument("source", metavar="OLD_KEY", help="the record that goes into the other one")
    p_merge.add_argument("--into", required=True, metavar="KEY", help="the record that stays")
    p_merge.add_argument("--who", help="who says so (default: your user name on this machine)")
    p_merge.add_argument("--why", metavar="TEXT", help="why they are the same, for the history")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _options().parse_args(argv)
    if args.cmd in ("put", "merge") and args.who is None:
        args.who = _user()
        print(f"Stored as {args.who}. Another name: --who NAME", file=sys.stderr)

    try:
        return _run(args)
    except sqlite3.Error as exc:
        # SQLite's own words are the only sign of a lock that Python 3.9 gives.
        if "locked" in str(exc) or "busy" in str(exc):
            return _tell(answer.failed(None, "STORE_BUSY", f"another program is writing to {args.db}", retry=answer.SAME))
        return _tell(answer.failed(None, "STORE_FAILED", f"{args.db} cannot be used as a store: {exc}"))
    except (OverflowError, UnicodeEncodeError):
        return _tell(answer.failed(None, "INVALID_ARGUMENTS", "a number is too large, or a text is not UTF-8"))
    except OSError as exc:
        return _tell(answer.failed(None, "STORE_FAILED", f"{exc.filename or args.db}: {exc.strerror or exc}"))


def _record(path: str) -> dict[str, Any]:
    """The record in a file, or a ValueError if `put` could not save it."""
    try:
        with open(path, encoding="utf-8") as handle:
            record = json.load(handle)
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror or exc}") from None
    except (ValueError, RecursionError):
        raise ValueError(f"{path} is not JSON") from None
    try:
        finding_report.check_record(record)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from None
    return record


def _run(args: argparse.Namespace) -> int:
    if args.cmd == "init":
        connect(args.db, create=True).close()
        return _tell(answer.found(STORE, {"store": args.db, "version": STORE_VERSION}))
    try:
        conn = connect(args.db)                 # a reading or writing command needs a store that exists
    except FileNotFoundError:
        return _tell(answer.failed(None, "NO_STORE", f"no store at {args.db}; run 'finding_store.py init {args.db}' first"))
    with contextlib.closing(conn):
        if args.cmd == "put":
            try:
                key, conflicts = put(conn, _record(args.record), who=args.who, why=args.why, label=args.label,
                                     crash_keys=args.crash_keys)
            except ValueError as exc:
                return _tell(answer.failed(FINDING, "NOT_A_RECORD", str(exc)))
            except (KeyError, TypeError, AttributeError, OverflowError, sqlite3.InterfaceError, sqlite3.ProgrammingError,
                    sqlite3.IntegrityError) as exc:
                return _tell(answer.failed(FINDING, "NOT_A_RECORD", f"{args.record} lacks a field, or has a wrong one: {exc}"))
            reply = get(conn, key)
            for c in conflicts:
                reply["gaps"].append(answer.gap("CRASH_KEY_HELD",
                    f"crash key {c['version']}:{c['value']} already points at {c['held_by']}; "
                    "left as it is. Moving it is a person's call (a merge)."))
            if conflicts and reply["status"] == "ok":
                reply["status"] = answer.PARTIAL
            return _tell(reply)
        if args.cmd == "get":
            return _tell(get(conn, args.key))
        if args.cmd == "list":
            return _tell(list_findings(conn, haste=args.haste, since=args.since, accepted=args.accepted))
        if args.cmd == "history":
            return _tell(history(conn, args.key))
        if args.cmd == "match":
            return _tell(match(conn, *args.crash_key))
        try:
            merge(conn, args.source, args.into, who=args.who, why=args.why)
        except KeyError as exc:
            return _tell(_no_such(FINDING, exc.args[0]))
        except ValueError as exc:
            return _tell(answer.failed(FINDING, "CANNOT_MERGE_INTO_SELF",
                                       f"cannot merge finding {exc.args[0]} into itself"))
        return _tell(get(conn, args.into))


if __name__ == "__main__":
    sys.exit(main())
