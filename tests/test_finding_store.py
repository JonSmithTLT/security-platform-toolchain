"""Tests of commands/finding_store.py: one versioned record per bug, with history, served in the answer form.

The test compares the answer with a known right one: the store round-trips a record, keeps old verdicts
in history, treats a crash key as a hint, and merges only when told. Fixtures are made-up findings.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

from jsonschema import Draft7Validator  # noqa: E402

import finding_report  # noqa: E402
import finding_store  # noqa: E402
from tests import answers  # noqa: E402

SCHEMAS = ROOT / "schemas/answers"


def _finding(key: str, title: str = "Huge memory request", crash: str = "k1") -> dict:
    return {
        "id": key,
        "title": title,
        "kind": "huge-allocation",
        "severity": "medium",
        "message": "A reader asked for a large buffer from a tiny input.",
        "cwe": ["CWE-789"],
        "location": {"file": "lib/sample_reader.c", "line": 108},
        "partial_fingerprints": {"spt.crashkey/1": crash},
    }


@pytest.fixture()
def store(tmp_path):
    conn = finding_store.connect(str(tmp_path / "s.db"), create=True)
    yield conn
    conn.close()


def _record(key: str, committed: int | None = None, crash: str = "k1") -> dict:
    return finding_report.build_record(_finding(key, crash=crash), where="library", committed_bytes=committed)


# --- round-trip ---------------------------------------------------------------------------------

def test_put_then_get(store):
    rec = _record("bug-a")
    finding_store.put(store, rec, who="tester", crash_keys=[("spt.crashkey/1", "k1")])
    got = finding_store.get(store, "bug-a")
    assert got["schema"] == "spt.answer/1"
    assert got["data_schema"] == "spt.finding/1"
    assert got["data"]["key"] == "bug-a"
    # The record's gaps travel as the answer's gaps.
    assert got["gaps"] == got["data"]["not_known"]


def test_every_command_answers_in_the_promised_form(tmp_path, capsys):
    db, record = str(tmp_path / "s.db"), tmp_path / "record.json"

    def ask(*words):
        code = finding_store.main([words[0], db, *words[1:]])
        told = answers.check(json.loads(capsys.readouterr().out))
        return code, told["status"], (told["error"] or {}).get("code"), told["data_schema"]

    assert ask("get", "bug-a") == (1, "error", "NO_STORE", None)
    assert ask("init") == (0, "ok", None, "spt.finding-store/1")
    assert ask("list") == (0, "empty", None, "spt.finding-list/1")
    record.write_text(json.dumps(_record("bug-a")), encoding="utf-8")
    assert ask("put", str(record), "--who", "tester") == (0, "partial", None, "spt.finding/1")
    assert ask("get", "bug-a") == (0, "partial", None, "spt.finding/1")
    assert ask("history", "bug-a") == (0, "ok", None, "spt.finding-history/1")
    assert ask("match", "--crash-key", "spt.crashkey/1:none") == (0, "unknown", None, "spt.finding-match/1")
    # There is nothing in the form of a finding to give for a key that nobody saved.
    assert ask("get", "nope") == (1, "error", "NO_SUCH_FINDING", "spt.finding/1")
    assert ask("history", "nope") == (1, "error", "NO_SUCH_FINDING", "spt.finding-history/1")
    assert ask("merge", "nope", "--into", "bug-a", "--who", "tester") == (1, "error", "NO_SUCH_FINDING", "spt.finding/1")


def test_what_goes_wrong_is_an_answer_too(tmp_path, capsys, monkeypatch):
    def ask(name, db, *words):
        assert finding_store.main([name, str(db), *map(str, words)]) == 1
        return answers.check(json.loads(capsys.readouterr().out))["error"]

    db, record, other = tmp_path / "s.db", tmp_path / "record.json", tmp_path / "other.db"
    assert finding_store.main(["init", str(db)]) == 0
    capsys.readouterr()
    assert ask("put", db, record, "--who", "t")["code"] == "NOT_A_RECORD"
    whole = _record("bug-a")
    for wrong in ("{", "[]", '{"a": 1}', '{"schema": "spt.finding/1"}', json.dumps({**whole, "key": ["bug-a"]}),
                  *(json.dumps({**whole, "not_known": gaps}) for gaps in (None, 3, "text", {}, [{"code": "A"}], ["text"])),
                  json.dumps({name: value for name, value in whole.items() if name != "not_known"}), json.dumps({**whole, "key": 3}),
                  *(json.dumps({**whole, "what": {**whole["what"], name: 3}}) for name in ("title", "kind")),
                  json.dumps({**whole, "so_what": {**whole["so_what"], "haste": "later"}})):
        record.write_text(wrong, encoding="utf-8")
        assert ask("put", db, record, "--who", "t")["code"] == "NOT_A_RECORD", wrong
    assert finding_store.main(["list", str(db)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "empty"      # nothing was half saved
    for content in (b"", b"This is not a store." * 100):
        other.write_bytes(content)
        for words in (["init"], ["list"], ["get", "bug-a"], ["history", "bug-a"]):
            assert ask(words[0], other, *words[1:])["code"] == "STORE_FAILED"
    assert ask("list", db, "--since", 2 ** 70)["code"] == ask("get", db, "\udcff")["code"] == "INVALID_ARGUMENTS"
    assert ask("init", tmp_path / "no-folder/s.db")["code"] == "STORE_FAILED"

    connect = finding_store.sqlite3.connect
    monkeypatch.setattr(finding_store.sqlite3, "connect", lambda path: connect(path, timeout=0.05))
    monkeypatch.setattr(finding_store, "BUSY_TIMEOUT_MS", 50)  # else the PRAGMA busy_timeout overrides the short connect timeout
    writer = connect(str(db), isolation_level=None)
    writer.execute("BEGIN EXCLUSIVE")
    told = ask("get", db, "bug-a")
    writer.close()
    assert (told["code"], told["retry"]) == ("STORE_BUSY", "same")


def test_a_merged_key_whose_finding_is_gone_is_an_error(store):
    for key in ("keep", "dup"):
        finding_store.put(store, _record(key, crash=key), who="t", crash_keys=[])
    finding_store.merge(store, "dup", "keep", who="t", why="same bug")
    store.execute("PRAGMA foreign_keys = OFF")
    store.execute("DELETE FROM finding WHERE key = 'keep'")
    told = answers.check(finding_store.get(store, "dup"))
    assert told["error"]["code"] == "NO_SUCH_FINDING" and "keep" in told["error"]["message"]


def test_list_and_history_validate_against_their_schemas(store):
    # Each data_schema the store serves must have a schema file a client can validate against.
    finding_store.put(store, _record("bug-s"), who="t", why="first")
    finding_store.put(store, _record("bug-s", committed=700_000_000), who="t", why="rescored")
    for answer_obj in (finding_store.list_findings(store), finding_store.history(store, "bug-s")):
        schema_path = SCHEMAS / (answer_obj["data_schema"].replace("/", ".") + ".json")
        assert schema_path.exists(), schema_path
        import json as _json
        validator = Draft7Validator(_json.loads(schema_path.read_text()))
        errors = sorted(validator.iter_errors(answer_obj["data"]), key=str)
        assert not errors, errors


# --- one record per bug, history keeps old verdicts ---------------------------------------------

def test_rescore_keeps_old_verdict_in_history(store):
    # First low (reserve only), then medium (committed over threshold): the store keeps both.
    finding_store.put(store, _record("bug-b"), who="tester", why="first")
    finding_store.put(store, _record("bug-b", committed=700_000_000), who="tester", why="measured memory")
    hist = finding_store.history(store, "bug-b")["data"]["changes"]
    assert [c["what"] for c in hist] == ["added", "changed"]
    assert hist[0]["to"] == "normal" and hist[0]["from"] is None
    assert hist[1]["from"] == "normal"          # the old verdict is kept
    assert hist[1]["who"] == "tester" and hist[1]["why"] == "measured memory"
    # Only one row for the bug, not one per write.
    assert finding_store.list_findings(store)["data"]["count"] == 1


# --- listing sorted by haste --------------------------------------------------------------------

def test_list_is_sorted_most_urgent_first(store):
    low = _record("bug-low")                                  # normal
    seg = finding_report.build_record(
        {"id": "bug-seg", "title": "Out-of-bounds read", "kind": "memory-safety", "severity": "high",
         "message": "m", "cwe": ["CWE-125"], "location": {"file": "lib/p.c", "line": 1}}, where="library")
    seg["reachability"] = {"verdict": "reached", "paths": [{"chain": [], "proven": True}],
                           "library_function": "f", "consumer_stack": [], "tried": []}
    seg = finding_report.score(seg)                            # emergency
    finding_store.put(store, low, who="t")
    finding_store.put(store, seg, who="t")
    findings = finding_store.list_findings(store)["data"]["findings"]
    assert [f["haste"] for f in findings] == ["emergency", "normal"]


# --- crash key is a hint ------------------------------------------------------------------------

def test_match_always_carries_the_hint_gap(store):
    finding_store.put(store, _record("bug-c"), who="t", crash_keys=[("spt.crashkey/1", "kc")])
    hit = finding_store.match(store, "spt.crashkey/1", "kc")
    assert hit["data"]["finding"] == "bug-c"
    assert [g["code"] for g in hit["gaps"]] == ["CRASH_KEY_IS_A_HINT"]
    miss = finding_store.match(store, "spt.crashkey/1", "unknown")
    assert miss["data"]["finding"] is None
    assert miss["status"] == "unknown"          # not found, but could not look everywhere -> not "none exists"
    assert [g["code"] for g in miss["gaps"]] == ["CRASH_KEY_IS_A_HINT"]


def test_match_declares_its_own_schema_and_validates(store):
    # match sends {crash_key, finding}, which is spt.finding-match/1, NOT the spt.finding/1 record form.
    finding_store.put(store, _record("bug-m"), who="t", crash_keys=[("spt.crashkey/1", "km")])
    for ans in (finding_store.match(store, "spt.crashkey/1", "km"),
                finding_store.match(store, "spt.crashkey/1", "none")):
        assert ans["data_schema"] == "spt.finding-match/1"
        schema_path = SCHEMAS / (ans["data_schema"].replace("/", ".") + ".json")
        assert schema_path.exists(), schema_path
        import json as _json
        errors = sorted(Draft7Validator(_json.loads(schema_path.read_text())).iter_errors(ans["data"]), key=str)
        assert not errors, errors


def test_put_links_the_records_own_crash_key_without_the_flag(store):
    # put with no --crash-key must still link the key carried in the record, so match finds it.
    rec = _record("bug-own", crash="kown")             # record's what.crash_key is ("spt.crashkey/1", "kown")
    assert rec["what"]["crash_key"] == {"version": "spt.crashkey/1", "value": "kown"}
    finding_store.put(store, rec, who="t")             # no crash_keys passed
    assert finding_store.match(store, "spt.crashkey/1", "kown")["data"]["finding"] == "bug-own"


# --- merge is person-driven ---------------------------------------------------------------------

def test_merge_moves_crash_keys_and_keeps_the_old_record(store):
    finding_store.put(store, _record("keep", crash="ka"), who="t", crash_keys=[("spt.crashkey/1", "ka")])
    finding_store.put(store, _record("dup", crash="kb"), who="t", crash_keys=[("spt.crashkey/1", "kb")])
    finding_store.merge(store, "dup", "keep", who="t", why="same bug")
    assert finding_store.list_findings(store)["data"]["count"] == 1   # the merged-away key is not listed
    assert finding_store.match(store, "spt.crashkey/1", "kb")["data"]["finding"] == "keep"
    assert [c["what"] for c in finding_store.history(store, "dup")["data"]["changes"]] == ["added", "merged"]


def test_get_a_merged_key_answers_with_the_surviving_finding(store):
    # A site that saved the old key must not get "no finding": get and history redirect to the merged-into key.
    finding_store.put(store, _record("keep", crash="ka"), who="t", crash_keys=[("spt.crashkey/1", "ka")])
    finding_store.put(store, _record("dup", crash="kb"), who="t", crash_keys=[("spt.crashkey/1", "kb")])
    finding_store.merge(store, "dup", "keep", who="t", why="same bug")
    got = finding_store.get(store, "dup")
    assert got["status"] != "empty"
    assert got["data"]["key"] == "keep"                              # the live finding, not the old shell
    merged = next(g for g in got["gaps"] if g["code"] == "MERGED_INTO")
    assert merged["at"] == ["keep"]
    hist = finding_store.history(store, "dup")
    assert [g["code"] for g in hist["gaps"]] == ["MERGED_INTO"]


def test_a_merge_chain_redirects_to_the_final_finding(store):
    # dup -> mid -> keep: getting dup must reach keep, not stop at mid.
    for k in ("keep", "mid", "dup"):
        finding_store.put(store, _record(k, crash=k), who="t", crash_keys=[("spt.crashkey/1", k)])
    finding_store.merge(store, "mid", "keep", who="t")
    finding_store.merge(store, "dup", "mid", who="t")
    assert finding_store.get(store, "dup")["data"]["key"] == "keep"


def test_connect_migrates_a_v1_store_without_merged_into(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE finding (key TEXT PRIMARY KEY, record TEXT)")   # a v1 finding table: no merged_into
    old.execute("INSERT INTO finding (key, record) VALUES ('k', '{}')")
    old.commit()
    old.close()
    conn = finding_store.connect(str(path))                                   # create=False -> _migrate runs
    columns = {r["name"] for r in conn.execute("PRAGMA table_info(finding)")}
    assert "merged_into" in columns
    assert conn.execute("SELECT record FROM finding WHERE key='k'").fetchone()["record"] == "{}"
    conn.close()


def test_a_fresh_put_reactivates_a_merged_key(store):
    finding_store.put(store, _record("keep"), who="t")
    finding_store.put(store, _record("dup"), who="t")
    finding_store.merge(store, "dup", "keep", who="t")
    finding_store.put(store, _record("dup"), who="t")                # scored again -> active bug again
    assert finding_store.get(store, "dup")["data"]["key"] == "dup"
    keys = {f["key"] for f in finding_store.list_findings(store)["data"]["findings"]}
    assert keys == {"keep", "dup"}


def test_merge_records_on_the_surviving_finding(store):
    finding_store.put(store, _record("keep", crash="ka"), who="t", crash_keys=[("spt.crashkey/1", "ka")])
    finding_store.put(store, _record("dup", crash="kb"), who="t", crash_keys=[("spt.crashkey/1", "kb")])
    finding_store.merge(store, "dup", "keep", who="t", why="same bug")
    # The surviving finding's own history shows the merge, not only the removed one's.
    kept = [c["what"] for c in finding_store.history(store, "keep")["data"]["changes"]]
    assert "changed" in kept


def test_merge_into_self_is_rejected_not_a_traceback(store):
    # Merging a finding into itself must not corrupt history or raise a raw IntegrityError.
    finding_store.put(store, _record("solo", crash="ks"), who="t", crash_keys=[("spt.crashkey/1", "ks")])
    with pytest.raises(ValueError):
        finding_store.merge(store, "solo", "solo", who="t", why="oops")
    # The finding and its mapping are untouched.
    assert finding_store.get(store, "solo")["status"] != "empty"
    assert finding_store.match(store, "spt.crashkey/1", "ks")["data"]["finding"] == "solo"


def test_put_reports_a_crash_key_already_held(store):
    finding_store.put(store, _record("bug-x", crash="k1"), who="t", crash_keys=[("spt.crashkey/1", "shared")])
    key, conflicts = finding_store.put(store, _record("bug-y", crash="k2"), who="t",
                                       crash_keys=[("spt.crashkey/1", "shared")])
    assert key == "bug-y"
    assert conflicts == [{"version": "spt.crashkey/1", "value": "shared", "held_by": "bug-x"}]
    # The mapping is NOT moved silently: a person must merge.
    assert finding_store.match(store, "spt.crashkey/1", "shared")["data"]["finding"] == "bug-x"


def test_list_recent_first_within_a_haste_band(store):
    import time
    finding_store.put(store, _record("old"), who="t")
    time.sleep(1)                                  # the store stamps whole seconds
    finding_store.put(store, _record("new"), who="t")
    keys = [f["key"] for f in finding_store.list_findings(store)["data"]["findings"]]
    assert keys.index("new") < keys.index("old")   # both "normal"; newest first


# --- incremental sync for a site that keeps a copy ---------------------------------------------

def test_list_carries_a_cursor_that_advances_per_write(store):
    assert finding_store.list_findings(store)["data"]["cursor"] == 0
    finding_store.put(store, _record("a"), who="t")
    c1 = finding_store.list_findings(store)["data"]["cursor"]
    finding_store.put(store, _record("b"), who="t")
    c2 = finding_store.list_findings(store)["data"]["cursor"]
    assert 0 < c1 < c2


def test_list_since_returns_only_what_changed_after_the_cursor(store):
    finding_store.put(store, _record("a"), who="t")
    cursor = finding_store.list_findings(store)["data"]["cursor"]   # a site saves this
    finding_store.put(store, _record("b"), who="t")                 # new work after the copy
    changed = finding_store.list_findings(store, since=cursor)["data"]
    assert [f["key"] for f in changed["findings"]] == ["b"]         # only the new one
    # Nothing new since the latest cursor.
    assert finding_store.list_findings(store, since=changed["cursor"])["data"]["count"] == 0


def test_list_since_reports_a_merge_with_its_target(store):
    finding_store.put(store, _record("keep"), who="t")
    finding_store.put(store, _record("dup"), who="t")
    cursor = finding_store.list_findings(store)["data"]["cursor"]
    finding_store.merge(store, "dup", "keep", who="t")
    changed = finding_store.list_findings(store, since=cursor)["data"]["findings"]
    by_key = {f["key"]: f for f in changed}
    assert by_key["dup"]["merged_into"] == "keep"                   # the site learns where dup went
    assert by_key["keep"]["merged_into"] is None                    # the surviving bug is still live
    # A plain list still hides the merged key and marks live rows merged_into null.
    plain = finding_store.list_findings(store)["data"]["findings"]
    assert [f["key"] for f in plain] == ["keep"]
    assert plain[0]["merged_into"] is None


def test_merge_unknown_key_raises(store):
    finding_store.put(store, _record("only"), who="t")
    with pytest.raises(KeyError):
        finding_store.merge(store, "ghost", "only", who="t")
    with pytest.raises(KeyError):
        finding_store.merge(store, "only", "ghost", who="t")


# --- open guards --------------------------------------------------------------------------------

def test_connect_missing_without_create_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        finding_store.connect(str(tmp_path / "absent.db"))


# --- several jobs writing at once ---------------------------------------------------------------

def test_connect_sets_a_busy_timeout_so_writers_wait(store):
    # Several jobs can write findings at once; a writer must wait for the lock, not fail at once with
    # "database is locked". The busy timeout is set explicitly, not left to Python's implicit default.
    assert store.execute("PRAGMA busy_timeout").fetchone()[0] >= 30000


def test_many_writers_at_once_all_land(tmp_path):
    # Tried for the first time: many jobs putting findings to one store concurrently. Every write must
    # land and none may raise "database is locked". (Also run in the real qa-native image, SQLite 3.26.)
    import threading

    db = str(tmp_path / "many.db")
    finding_store.connect(db, create=True).close()
    errors: list[Exception] = []

    def job(n: int) -> None:
        try:
            for i in range(5):
                conn = finding_store.connect(db)
                finding_store.put(conn, _record(f"bug-{n}-{i}"), who=f"job{n}")
                conn.close()
        except Exception as exc:  # noqa: BLE001 - the test records any failure, locks included
            errors.append(exc)

    threads = [threading.Thread(target=job, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors
    conn = finding_store.connect(db)
    assert conn.execute("SELECT COUNT(*) FROM finding").fetchone()[0] == 6 * 5
    conn.close()


# --- opening an older-version store -------------------------------------------------------------

def test_opening_an_older_version_store_migrates_and_reads(tmp_path):
    # Tried for the first time: open a store written by an earlier version. v1 had no `merged_into`
    # column and version 1 in `store`. connect must add the column without rewriting data, and reads work.
    import json
    import sqlite3

    db = str(tmp_path / "old.db")
    schema = finding_store.SCHEMA_SQL.read_text(encoding="utf-8")
    v1_lines, skip = [], 0
    for line in schema.splitlines():                       # drop the merged_into column + its comment lines
        if "merged_into TEXT," in line:
            skip = 2
            continue
        if skip and line.strip().startswith("-- "):
            skip -= 1
            continue
        v1_lines.append(line)
    old = sqlite3.connect(db)
    old.executescript("\n".join(v1_lines))
    old.execute("INSERT INTO store (version, created) VALUES (1, '2026-01-01T00:00:00+00:00')")
    rec = _record("old-bug")
    old.execute(
        "INSERT INTO finding (key,title,haste,bad,easy,where_,kind,private,created,updated,record) "
        "VALUES (?,?,?,?,?,?,?,1,?,?,?)",
        ("old-bug", rec["what"]["title"], rec["so_what"]["haste"], rec["scores"]["bad"]["score"],
         rec["scores"]["easy"]["score"], rec["triage"]["what"]["where"], rec["what"]["kind"],
         "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00", json.dumps(rec)))
    old.commit()
    assert "merged_into" not in {r[1] for r in old.execute("PRAGMA table_info(finding)")}
    old.close()

    conn = finding_store.connect(db)                       # current code opens the v1 store
    assert "merged_into" in {r["name"] for r in conn.execute("PRAGMA table_info(finding)")}
    got = finding_store.get(conn, "old-bug")
    assert got["data"]["key"] == "old-bug"                 # the old record reads back
    conn.close()
