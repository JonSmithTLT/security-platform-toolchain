"""Reconcile one verified listing with an independent, single-writer point store."""

import hashlib
import heapq
import math
import sqlite3
import struct
import uuid
from dataclasses import dataclass
from operator import mul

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


class SQLiteSharedPoints:
    """Opt-in local store. Keep immutable dense bytes apart from revision-specific points."""

    def __init__(self, path, identity, *, create):
        self.db = sqlite3.connect(path) if create else reopen(path, {"vectors", "memberships", "point_set"})
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            if create:
                with self.db:
                    self.db.executescript("""
                        BEGIN;
                        CREATE TABLE point_set (id BLOB NOT NULL);
                        CREATE TABLE vectors (
                            profile TEXT NOT NULL, input TEXT NOT NULL, vector BLOB NOT NULL,
                            PRIMARY KEY (profile, input)
                        );
                        CREATE TABLE memberships (
                            id TEXT PRIMARY KEY, generation TEXT NOT NULL, chunk TEXT NOT NULL,
                            profile TEXT NOT NULL, input TEXT NOT NULL, digest TEXT NOT NULL,
                            FOREIGN KEY (profile, input) REFERENCES vectors (profile, input)
                        ) WITHOUT ROWID;
                    """)
                    self.db.execute("INSERT INTO point_set VALUES (?)", (identity,))
            require(self.db.execute("SELECT id FROM point_set").fetchall() == [(identity,)],
                    "wrong shared point store")
        except Exception:
            self.close()
            raise

    def payloads(self, profile, inputs):
        marks = ",".join("?" for _ in inputs)
        return dict(self.db.execute(f"SELECT input, vector FROM vectors WHERE profile=? AND input IN ({marks})",
                                    [profile, *inputs]))

    def fetch(self, ids):
        marks = ",".join("?" for _ in ids)
        # An inner join would mistake a dangling membership for a missing point.
        rows = self.db.execute(f"""
            SELECT id, generation, chunk, m.profile, m.input, digest, vector
            FROM memberships m LEFT JOIN vectors USING (profile, input)
            WHERE id IN ({marks})""", ids)
        found = {}
        for key, generation, chunk, profile, source, digest, raw in rows:
            require(type(raw) is bytes and len(raw) <= 4 * 16384, "missing or invalid shared vector")
            payload = dict(generation=generation, chunk_id=chunk, profile_sha256=profile,
                           input_sha256=source, vector_sha256=digest)
            found[key] = dict(id=key, vector=unpack(raw, len(raw) // 4), payload=payload)
        return found

    def put(self, points):
        """Atomically add a batch. Return the number of new dense rows, excluding reused bytes."""
        profile = points[0]["payload"]["profile_sha256"]
        vectors, rows = {}, []
        for point in points:
            payload = point["payload"]
            source = payload["input_sha256"]
            raw = pack(point["vector"], len(point["vector"]))
            require(payload["profile_sha256"] == profile and sha(raw) == payload["vector_sha256"]
                    and vectors.setdefault(source, raw) == raw, "conflicting shared vector")
            rows.append((point["id"], payload["generation"], payload["chunk_id"], profile,
                         source, payload["vector_sha256"]))
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            for source, raw in self.payloads(profile, vectors).items():
                require(vectors.pop(source) == raw, "conflicting shared vector")
            self.db.executemany("INSERT INTO vectors VALUES (?, ?, ?)",
                                ((profile, source, raw) for source, raw in vectors.items()))
            self.db.executemany("INSERT INTO memberships VALUES (?, ?, ?, ?, ?, ?)", rows)
        return len(vectors)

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
        self.shared = isinstance(points, SQLiteSharedPoints)
        self.job = job
        self.meta = meta
        self.dimensions = dimensions
        self.generation = profile_id(meta)

    def _member(self, row, key, digest, receipt):
        identifier, start, raw, evidence_sha, expected_input = row
        data = decode(raw)
        text = saved_changes.keywords(data)
        reference = saved_changes.reference(start, raw, evidence_sha, text)
        require(reference["input_sha256"] == expected_input, "stored input mismatch")
        profile = self.meta["profile_sha256"]
        chunk = profile_id([self.meta["source_id"], self.meta["source"]["revision"],
                            self.meta["manifest_sha256"], identifier, reference])
        point = str(uuid.UUID(hex=profile_id([self.generation, chunk])[:32]))
        payload = {"generation": self.generation, "chunk_id": chunk, "profile_sha256": profile,
                   "input_sha256": expected_input}
        hit = {"record_id": identifier, "point_id": point, "chunk_id": chunk, "data": data, **reference}
        require(receipt is None or (digest and receipt == (point, digest)), "conflicting vector link")
        return Member(text, key, hit, payload, digest, receipt is not None)

    def _members(self, group):
        # Each lookup has at most BATCH keys. Match by identity, then retain
        # listing order even when the database returns rows in another order.
        keys = [profile_id([self.meta["profile_sha256"], row[-1]]) for row in group]
        marks = ",".join("?" for _ in group)
        digests = dict(self.db.execute(f"SELECT key, sha FROM digests WHERE key IN ({marks})", keys))
        links = self.db.execute(f"SELECT id, point, sha FROM links WHERE job=? AND id IN ({marks})",
                                [self.job, *(row[1] for row in group)])
        receipts = {identifier: (point, digest) for identifier, point, digest in links}
        return [self._member(row[1:], key, digests.get(key), receipts.get(row[1]))
                for row, key in zip(group, keys, strict=True)]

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
            batch = self._members(group)
            self._fetch(batch)
            count += len(batch)
            yield batch
        require(count == self.meta["listed_function_count"], "incomplete stored listing")

    def _missing(self, writes):
        missing = {}
        if not writes:
            return missing
        keys = [item.key for item in writes]
        marks = ",".join("?" for _ in keys)
        cached = dict(self.db.execute(f"SELECT key, vector FROM cache WHERE key IN ({marks})", keys))
        shared = {}
        if self.shared:
            shared = self.points.payloads(self.meta["profile_sha256"],
                                          [item.payload["input_sha256"] for item in writes])
        for item in writes:
            source = item.payload["input_sha256"]
            if source in shared:
                raw = shared[source]
                require(cached.get(item.key, raw) == raw, "conflicting pending vector")
            elif item.key in cached:
                raw = cached[item.key]
            else:
                # Shared storage retains all confirmed bytes. A known digest with
                # neither durable nor pending bytes indicates a partial restore.
                require(not self.shared or item.digest is None, "missing shared vector")
                missing.setdefault(item.key, []).append(item)
                continue
            require(type(raw) is bytes and sha(raw) == item.digest, "damaged vector cache")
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
                created = self.points.put([dict(id=item.hit["point_id"], vector=item.vector,
                                                payload=item.expected_payload()) for item in writes])
                self._fetch(writes, readback=True)
                stats["point_writes"] += len(writes)
                if self.shared:
                    stats["vector_writes"] += created
                    stats["vector_reuses"] += len(writes) - created
            # Point writes are durable independently. A failed ledger commit must
            # leave these members pending, including previously unlinked points.
            next_stats = stats.copy()
            next_stats["receipt_writes"] += len(writes) + len(repairs)
            next_stats["receipt_repairs"] += len(repairs)
            next_stats["pending"] -= len(batch)
            next_stats["verified"] += len(batch)
            with self.db:
                self.db.executemany("INSERT OR REPLACE INTO links VALUES (?, ?, ?, ?)",
                                    ((self.job, item.hit["record_id"], item.hit["point_id"], item.digest)
                                     for item in writes + repairs))
                if self.shared:
                    # Keep the independent digest. Retire transient encoder bytes
                    # only together with receipts for verified durable memberships.
                    marks = ",".join("?" for _ in batch)
                    self.db.execute(f"DELETE FROM cache WHERE key IN ({marks})", [item.key for item in batch])
                self.db.execute("UPDATE jobs SET progress=? WHERE job=?", (encode(next_stats), self.job))
            stats.update(next_stats)
            if checkpoint:
                checkpoint()

    def verified(self):
        for batch in self.batches():
            for item in batch:
                require(item.linked and item.vector is not None, "missing point or receipt")
                yield item

    def search(self, vector, limit):
        return next(self.ranked([pack(vector, self.dimensions)], limit))

    def ranked(self, queries, limit):
        """Yield exact result pages for packed queries after one fully verified scan."""
        require(type(limit) is int and 1 <= limit <= 20, "invalid result limit")
        require(1 <= len(queries) <= 32, "invalid query count")
        rankings = []
        for raw in queries:
            query = unpack(raw, self.dimensions)
            rankings.append((query, math.hypot(*query), []))
        for position, item in enumerate(self.verified()):
            length = math.hypot(*item.vector)
            for query, norm, heap in rankings:
                # Both vectors were unpacked against the same dimension.
                score = math.fsum(map(mul, item.vector, query)) / (length * norm)
                if len(heap) == limit and score <= heap[0][0]:
                    continue
                hit = {**item.hit, "score": score, "vector_sha256": item.digest}
                if len(queries) > 1:
                    del hit["data"]
                # Earlier listing rows win equal scores, including at the cutoff.
                entry = (score, -position, hit)
                if len(heap) < limit:
                    heapq.heappush(heap, entry)
                else:
                    heapq.heapreplace(heap, entry)

        for _, _, heap in rankings:
            hits = [hit for _, _, hit in sorted(heap, reverse=True)]
            heap.clear()
            if len(queries) > 1:
                self._read_page(hits)
            yield hits

    def _read_page(self, hits):
        # Keep large function comments out of the per-question heaps. Reopen
        # only one winning page at a time and bind it to the bytes we scored.
        marks = ",".join("?" for _ in hits)
        rows = self.db.execute(f"SELECT id, raw FROM members WHERE job=? AND id IN ({marks})",
                               [self.job, *(hit["record_id"] for hit in hits)])
        records = dict(rows)
        for hit in hits:
            raw = records.get(hit["record_id"])
            require(isinstance(raw, bytes) and sha(raw) == hit["evidence"]["sha256"], "changed result record")
            # The same result can win several questions. Keep each citation independent.
            hit["evidence"] = hit["evidence"].copy()
            hit["data"] = decode(raw)
