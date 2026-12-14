"""Keep a paged change list in the same SQLite generation as its searchable records."""

import hashlib
import json
import re

from commands.ghidra_reader import profile
from common import spt_export as export
from common.spt_export import require
from common.write_export import encode


EVIDENCE = "evidence/source.bin"
RENDERING = "ghidra.listed-functions.text.v1"


def keywords(data):
    fields = [data["address"] + " " + data["name"], data["signature"], data["plate_comment"]]
    return "\n".join(filter(None, fields))


def reference(start, raw, digest, text):
    require(hashlib.sha256(raw).hexdigest() == digest, "damaged index evidence")
    return {
        "evidence": {"path": EVIDENCE, "offset": start, "length": len(raw), "sha256": digest},
        "input_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }


def previous_selection(args, selected):
    require(0 < args.previous_revision < args.revision, "expected an earlier saved revision")
    require(re.fullmatch(profile.DIGEST, args.previous_manifest_sha256)
            and args.previous_manifest_sha256 != args.manifest_sha256, "invalid previous manifest")
    return {**selected, "source": {**selected["source"], "revision": args.previous_revision},
            "manifest_sha256": args.previous_manifest_sha256}


class Refresh:
    """Record citations as we ingest each function. Reuse terms only for identical text."""

    def __init__(self, db, prior_uri, previous):
        self.db = db
        self.previous = previous
        self.counts = dict(added=0, changed=0, unchanged=0, removed=0, inputs=0)
        self.n = 0
        db.execute("ATTACH DATABASE ? AS prior", (prior_uri,))
        db.execute("CREATE TABLE changes (n INTEGER PRIMARY KEY, id TEXT UNIQUE, kind TEXT, "
                   "previous BLOB, input_n INTEGER UNIQUE)")

    def add(self, identifier, data, text, old):
        """Return True when the current row can use the previous search postings."""
        before = None
        kind = "added"
        reuse = False
        if old is not None:
            start, raw, digest = old
            old_data = export.decode(raw)
            old_text = keywords(old_data)
            before = encode(reference(start, raw, digest, old_text))
            kind = "removed" if data is None else "unchanged" if data == old_data else "changed"
            reuse = text == old_text
        self.n += 1
        self.counts[kind] += 1
        input_n = None
        if data is not None and not reuse:
            self.counts["inputs"] += 1
            input_n = self.counts["inputs"]
        self.db.execute("INSERT INTO changes VALUES (?, ?, ?, ?, ?)",
                        (self.n, identifier, kind, before, input_n))
        return reuse

    def record(self, identifier, data, text):
        old = self.db.execute("SELECT start, raw, sha FROM prior.functions WHERE id = ?",
                              (identifier,)).fetchone()
        return self.add(identifier, data, text, old)

    def finish(self):
        # Neither position in a page nor byte offset is a stable function ID.
        for identifier, start, raw, digest in self.db.execute(
            "SELECT id, start, raw, sha FROM prior.functions AS p "
            "WHERE NOT EXISTS (SELECT 1 FROM main.functions AS f WHERE f.id = p.id) ORDER BY p.n"
        ):
            self.add(identifier, None, None, (start, raw, digest))
        # SQLite can start with the many NULL input_n entries and rescan all
        # prior terms for each function. CROSS JOIN keeps the (term, n) index
        # outermost. Look up each posting's new ordinal by stable function ID.
        self.db.execute(
            "INSERT INTO main.terms SELECT t.term, f.n FROM prior.terms AS t "
            "CROSS JOIN prior.functions AS p CROSS JOIN main.functions AS f CROSS JOIN main.changes AS c "
            "WHERE p.n = t.n AND f.id = p.id AND c.id = f.id AND c.input_n IS NULL"
        )
        report = {"format": "spt.saved-changes/1", "rendering": RENDERING,
                  "previous": self.previous, "counts": self.counts}
        self.db.execute("CREATE TABLE refresh (value BLOB, checksum TEXT)")
        self.db.execute("INSERT INTO refresh VALUES (?, ?)", (encode(report), checksum(self.db, report)))
        return report


def checksum(db, report):
    """Catch damaged rows before returning an existing receipt on a retry."""
    digest = hashlib.sha256(encode(report))
    for query in (
        "SELECT n, id, start, hex(raw), sha FROM main.functions ORDER BY n",
        "SELECT term, n FROM main.terms ORDER BY term, n",
        "SELECT n, id, kind, hex(previous), input_n FROM changes ORDER BY n",
    ):
        for row in db.execute(query):
            digest.update(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return digest.hexdigest()


def receipt(db, previous, *, retry=False):
    (raw, digest), = db.execute("SELECT value, checksum FROM refresh")
    report = export.decode(raw)
    require(report["format"] == "spt.saved-changes/1" and report["rendering"] == RENDERING
            and all(report["previous"][k] == v for k, v in previous.items()),
            "wrong refresh predecessor or format")
    if retry:
        require(checksum(db, report) == digest, "damaged refresh")
    return report


def page(db, args, meta, previous):
    report = receipt(db, previous)
    counts = report["counts"]
    total = counts["inputs"] if args.inputs_only else meta["listed_function_count"] + counts["removed"]
    require(0 <= args.offset <= 2 * export.MAX_RECORDS and 1 <= args.limit <= 20, "invalid page")
    position = "c.input_n" if args.inputs_only else "c.n"
    records = []
    for n, identifier, kind, before, input_n, start, raw, digest in db.execute(
        f"SELECT {position}, c.id, c.kind, c.previous, c.input_n, f.start, f.raw, f.sha "
        f"FROM changes AS c LEFT JOIN functions AS f ON c.id = f.id "
        f"WHERE {position} > ? ORDER BY {position} LIMIT ?", (args.offset, args.limit),
    ):
        require(n == args.offset + len(records) + 1, "incomplete change page")
        old = None if before is None else export.decode(before)
        current = text = None
        if raw is not None:
            text = keywords(export.decode(raw))
            current = reference(start, raw, digest, text)
        require((old is None) == (kind == "added") and (current is None) == (kind == "removed"),
                "invalid change references")
        records.append({"record_id": identifier, "change": kind, "previous": old, "current": current,
                        "input_text": text if input_n is not None else None})
    require(len(records) == min(args.limit, max(0, total - args.offset)), "incomplete change page")
    end = args.offset + len(records)
    return {**meta, "refresh": report, "inputs_only": args.inputs_only, "records": records,
            "page": {"offset": args.offset, "limit": args.limit, "total": total,
                     "next_offset": end if end < total else None}}
