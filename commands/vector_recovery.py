"""Reconcile one verified listing with an independent, single-writer point store."""

import hashlib
import heapq
import math
import sqlite3
import struct
import uuid
from dataclasses import dataclass

from commands import saved_changes
from commands.ghidra_reader.profile import profile_id
from common.spt_export import InvalidExport, decode, require
from common.write_export import encode


BATCH = 32


def member_batches(db, job):
    """Finish each SELECT before yielding so a controller can commit a stop request."""
    sql = "SELECT n, id, start, raw, sha, input_sha FROM members WHERE job=?"
    page, args = sql, (job,)
    while rows := db.execute(page + " ORDER BY n LIMIT ?", (*args, BATCH)).fetchall():
        yield rows
        page, args = sql + " AND n>?", (job, rows[-1][0])


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fingerprint(profile):
    labels = {"scope", "destination", "model", "revision", "preprocessing", "context", "normalization"}
    require(type(profile) is dict and set(profile) == labels | {"dimensions", "max_input_bytes"},
            "invalid encoder profile")
    for name in labels:
        value = profile[name]
        require(type(value) is str and 0 < len(value) <= 512 and value.isprintable() and value == value.strip(),
                "invalid encoder label")
    for name, maximum in (("dimensions", 16384), ("max_input_bytes", 1048576)):
        require(type(profile[name]) is int and 1 <= profile[name] <= maximum, "invalid encoder limit")
    return profile_id({"profile": profile, "rendering": saved_changes.RENDERING, "vector": "float32-le"})


def pack(vector, dimensions):
    """Quantize once before hashing so an ordinary float32 round trip is exact."""
    require(type(vector) is list and len(vector) == dimensions
            and all(type(x) in (int, float) for x in vector), "invalid vector")
    try:
        raw = struct.pack(f"<{dimensions}f", *vector)
    except (struct.error, OverflowError):
        raise InvalidExport("invalid float32 value") from None
    unpack(raw, dimensions)
    return raw


def unpack(raw, dimensions):
    require(type(raw) is bytes and len(raw) == 4 * dimensions, "invalid stored vector")
    values = list(struct.unpack(f"<{dimensions}f", raw))
    require(any(values) and all(map(math.isfinite, values)), "zero or nonfinite vector")
    return values


def ordered(rows, size, dimensions):
    require(type(rows) is list and len(rows) == size, "incomplete encoder response")
    values = [None] * size
    for row in rows:
        index = row.get("index") if type(row) is dict else None
        require(type(index) is int and 0 <= index < size and values[index] is None, "invalid encoder index")
        values[index] = pack(row.get("embedding"), dimensions)
    return values


def reopen(path, tables):
    """Open an existing collection database without creating files or repairing its schema."""
    db = sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True)
    try:
        names = {name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        require(tables <= names, "incomplete collection schema")
    except Exception:
        db.close()
        raise
    return db


class SQLitePoints:
    """Offline adapter. The writer commits independently of all receipt updates."""

    def __init__(self, path, *, create=True):
        if create:
            self.db = sqlite3.connect(path)
            self.db.execute("CREATE TABLE IF NOT EXISTS points (id TEXT PRIMARY KEY, vector BLOB, payload BLOB)")
        else:
            self.db = reopen(path, {"points"})

    def fetch(self, ids):
        marks = ",".join("?" for _ in ids)
        rows = self.db.execute(f"SELECT id, vector, payload FROM points WHERE id IN ({marks})", ids)
        return {key: dict(id=key, vector=unpack(raw, len(raw) // 4), payload=decode(data))
                for key, raw, data in rows}

    def put(self, points):
        with self.db:
            self.db.executemany("INSERT INTO points VALUES (?, ?, ?)",
                                ((p["id"], pack(p["vector"], len(p["vector"])), encode(p["payload"]))
                                 for p in points))

    def close(self):
        self.db.close()


@dataclass
class Member:
    text: str
    key: str
    hit: dict
    payload: dict
    digest: str | None
    linked: bool
    vector: list | None = None

    def expected_payload(self):
        return {**self.payload, "vector_sha256": self.digest}


class Recovery:
    def __init__(self, db, points, job, meta, dimensions):
        self.db = db
        self.points = points
        self.job = job
        self.meta = meta
        self.dimensions = dimensions
        self.generation = profile_id(meta)

    def _member(self, row):
        identifier, start, raw, digest, expected_input = row
        data = decode(raw)
        text = saved_changes.keywords(data)
        reference = saved_changes.reference(start, raw, digest, text)
        require(reference["input_sha256"] == expected_input, "stored input mismatch")
        profile = self.meta["profile_sha256"]
        key = profile_id([profile, expected_input])
        chunk = profile_id([self.meta["source_id"], self.meta["source"]["revision"],
                            self.meta["manifest_sha256"], identifier, reference])
        point = str(uuid.UUID(hex=profile_id([self.generation, chunk])[:32]))
        payload = {"generation": self.generation, "chunk_id": chunk, "profile_sha256": profile,
                   "input_sha256": expected_input}
        hit = {"record_id": identifier, "point_id": point, "chunk_id": chunk, "data": data, **reference}
        expected = self.db.execute("SELECT sha FROM digests WHERE key=?", (key,)).fetchone()
        receipt = self.db.execute("SELECT point, sha FROM links WHERE job=? AND id=?",
                                  (self.job, identifier)).fetchone()
        require(receipt is None or (expected and receipt == (point, expected[0])), "conflicting vector link")
        return Member(text, key, hit, payload, expected[0] if expected else None, receipt is not None)

    def _fetch(self, batch, *, readback=False):
        ids = [item.hit["point_id"] for item in batch]
        found = self.points.fetch(ids.copy())
        require(type(found) is dict and found.keys() <= set(ids), "invalid point lookup")
        for item, point_id in zip(batch, ids, strict=True):
            if point_id not in found:
                require(not readback, "point missing on readback")
                continue
            point = found[point_id]
            require(item.digest and type(point) is dict and point.get("id") == point_id
                    and point.get("payload") == item.expected_payload(), "unexpected point identity")
            raw = pack(point.get("vector"), self.dimensions)
            require(sha(raw) == item.digest, "vector digest mismatch")
            item.vector = unpack(raw, self.dimensions)

    def batches(self):
        count = 0
        for group in member_batches(self.db, self.job):
            batch = [self._member(row[1:]) for row in group]
            self._fetch(batch)
            count += len(batch)
            yield batch
        require(count == self.meta["listed_function_count"], "incomplete stored listing")

    def _missing(self, writes):
        missing = {}
        for item in writes:
            cached = self.db.execute("SELECT vector FROM cache WHERE key=?", (item.key,)).fetchone()
            if cached is None:
                missing.setdefault(item.key, []).append(item)
                continue
            raw, = cached
            require(sha(raw) == item.digest, "damaged vector cache")
            item.vector = unpack(raw, self.dimensions)
        return missing

    def inputs(self):
        """Yield only inputs with neither a verified point nor a cached vector."""
        for batch in self.batches():
            for items in self._missing([item for item in batch if item.vector is None]).values():
                item = items[0]
                yield {"profile_sha256": self.meta["profile_sha256"],
                       "input_sha256": item.payload["input_sha256"], "text": item.text}

    def _encode(self, missing, embed):
        rows = embed([items[0].text for items in missing.values()])
        vectors = ordered(rows, len(missing), self.dimensions)
        # Persist both the bytes and independent expectations before any point write.
        with self.db:
            for (key, items), raw in zip(missing.items(), vectors, strict=True):
                digest = sha(raw)
                if items[0].digest is None:
                    self.db.execute("INSERT INTO digests VALUES (?, ?)", (key, digest))
                require(items[0].digest in (None, digest), "encoder changed for a retained input")
                self.db.execute("INSERT INTO cache VALUES (?, ?)", (key, raw))
                for item in items:
                    item.digest = digest
                    item.vector = unpack(raw, self.dimensions)

    def reconcile(self, embed, stats, *, checkpoint=None):
        # Recheck a cached profile-aware callback against the job consuming it.
        # Plain application callbacks remain responsible for their own binding.
        profile = self.meta["profile_sha256"]
        require(getattr(embed, "profile_sha256", profile) == profile, "wrong document encoder")
        if checkpoint:
            checkpoint()
        for batch in self.batches():
            writes = [item for item in batch if item.vector is None]
            repairs = [item for item in batch if item.vector is not None and not item.linked]
            missing = self._missing(writes)
            stats["cache_hits"] += sum(item.vector is not None for item in writes)
            if missing:
                self._encode(missing, embed)
                stats["document_inputs"] += len(missing)
            if writes:
                self.points.put([dict(id=item.hit["point_id"], vector=item.vector,
                                      payload=item.expected_payload()) for item in writes])
                self._fetch(writes, readback=True)
                stats["point_writes"] += len(writes)
            with self.db:
                self.db.executemany("INSERT OR REPLACE INTO links VALUES (?, ?, ?, ?)",
                                    ((self.job, item.hit["record_id"], item.hit["point_id"], item.digest)
                                     for item in writes + repairs))
                stats["receipt_writes"] += len(writes) + len(repairs)
                stats["receipt_repairs"] += len(repairs)
                stats["pending"] -= len(batch)
                stats["verified"] += len(batch)
                self.db.execute("UPDATE jobs SET progress=? WHERE job=?", (encode(stats), self.job))
            if checkpoint:
                checkpoint()

    def verified(self):
        for batch in self.batches():
            for item in batch:
                require(item.linked and item.vector is not None, "missing point or receipt")
                yield item

    def search(self, vector, limit):
        require(type(limit) is int and 1 <= limit <= 20, "invalid result limit")
        query = unpack(pack(vector, self.dimensions), self.dimensions)
        length = math.hypot(*query)

        def ranked():
            for item in self.verified():
                score = math.fsum(a * b for a, b in zip(item.vector, query, strict=True))
                score /= math.hypot(*item.vector) * length
                yield {**item.hit, "score": score, "vector_sha256": item.digest}

        return heapq.nlargest(limit, ranked(), key=lambda hit: hit["score"])
