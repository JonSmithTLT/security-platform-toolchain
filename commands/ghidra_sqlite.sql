-- The tables of the SQLite file that `ghidra_sqlite.py` makes from a Ghidra export. Everything here runs on SQLite 3.26 (Rocky Linux 8).
-- An address is a whole number, so write 0x101374 in a query, and it counts within its `space`, which is '' for the program's own memory.
-- From 0x8000000000000000 up it is a negative number, so compare a range only with addresses of the same half.
-- The ids are of this file. In another export of the same program, a record is the same if it has the same `key`.

-- What this file is, and what is really in it ------------------------------------------------------------------
CREATE TABLE program (name TEXT, file_name TEXT, language TEXT, compiler TEXT, image_base TEXT, created TEXT, ghidra TEXT, manifest TEXT NOT NULL,
  snapshot TEXT NOT NULL,                   -- SHA-256 of the manifest: names exactly this export in a citation
  sha256 TEXT, size INTEGER,                -- of the binary. A Ghidra Server may not know them
  server TEXT, repository TEXT, program_path TEXT, revision INTEGER, analysis_timed_out INTEGER,
  operations TEXT NOT NULL CHECK (operations IN ('collected', 'not_collected')),       -- whether `operation` = 'add' and calls to an unknown target can be found for this processor
  rules INTEGER NOT NULL,                   -- version of the rules that give `operation` and `sure`
  verdict TEXT NOT NULL, headline TEXT NOT NULL, report TEXT NOT NULL,
  checkpoint TEXT);                         -- what --fill-gaps needs besides the records. NULL: the export came without it. One row
CREATE TABLE exported (kind TEXT PRIMARY KEY) WITHOUT ROWID;                           -- the kinds that were asked for
CREATE TABLE finding (code TEXT PRIMARY KEY, level TEXT NOT NULL, count INTEGER NOT NULL, text TEXT NOT NULL);
CREATE TABLE field_fill (kind TEXT, field TEXT, filled INTEGER, empty INTEGER, does_not_apply INTEGER, failed INTEGER, not_exported INTEGER,
  null_without_reason INTEGER, PRIMARY KEY (kind, field)) WITHOUT ROWID;
CREATE TABLE trust (function INTEGER PRIMARY KEY REFERENCES function, grade TEXT NOT NULL, reasons TEXT, lost REAL, size INTEGER, details TEXT);
CREATE TABLE not_found (address INTEGER PRIMARY KEY, size INTEGER, missing_bytes INTEGER, details TEXT NOT NULL);

-- The export itself, line by line as it was written. All other tables are made from it ----------------------------
CREATE TABLE record (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL UNIQUE, name TEXT NOT NULL, address TEXT, status TEXT NOT NULL,
  position INTEGER NOT NULL UNIQUE, digest BLOB NOT NULL, stage TEXT, error TEXT, message TEXT,
  line BLOB NOT NULL);                      -- raw deflate with the dictionary of its kind
CREATE TABLE dictionary (kind TEXT PRIMARY KEY, bytes BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE derived (kind TEXT NOT NULL, n INTEGER NOT NULL, lines BLOB NOT NULL, PRIMARY KEY (kind, n)) WITHOUT ROWID;   -- the rows on the use of globals

-- History ------------------------------------------------------------------------------------------------------
-- Old values, kept when an export replaces another one of the same program. This table is the only one that is not in the JSON:
-- an update copies it into the new file as it is.
CREATE TABLE export_run (id INTEGER PRIMARY KEY, snapshot TEXT NOT NULL, created TEXT, label TEXT, path TEXT);   -- label: what the user calls the pass. path: in a Ghidra project
CREATE TABLE change (run INTEGER NOT NULL REFERENCES export_run, kind TEXT NOT NULL, key TEXT NOT NULL,        -- run: the export that brought the new values
  what TEXT NOT NULL CHECK (what IN ('added', 'changed', 'removed')),
  markup INTEGER NOT NULL,                  -- 1: a name, type, signature or comment of this record changed. 0: it only follows from another change
  person INTEGER NOT NULL,                  -- 1: a name, signature, symbol or variable that a person had set is set by something else now, or gone
  old_name TEXT, new_name TEXT, old_source TEXT, new_source TEXT,   -- source as Ghidra has it: USER_DEFINED, AI, ANALYSIS, IMPORTED, DEFAULT
  old BLOB,                                 -- the whole old record as it was written, zlib. NULL if there was none
  old_grade TEXT,                           -- what `trust` said of the old C. NULL: no function, or not known
  PRIMARY KEY (run, key));
-- Functions without usable C now that had some before. `change` has the old record, under the run that took it away.
CREATE TABLE earlier_c (function INTEGER PRIMARY KEY REFERENCES record, run INTEGER NOT NULL REFERENCES export_run);

-- Things that have a name ---------------------------------------------------------------------------------------
CREATE TABLE type (id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, name TEXT, class TEXT, size INTEGER, base INTEGER REFERENCES type);
CREATE TABLE member (type INTEGER NOT NULL REFERENCES type, n INTEGER NOT NULL, offset INTEGER, size INTEGER, name TEXT, member_type INTEGER REFERENCES type, comment TEXT,
  PRIMARY KEY (type, n)) WITHOUT ROWID;
CREATE TABLE layout (type INTEGER NOT NULL REFERENCES type, offset INTEGER NOT NULL, size INTEGER NOT NULL, path TEXT NOT NULL,
  owner INTEGER NOT NULL REFERENCES type, member TEXT, PRIMARY KEY (type, path)) WITHOUT ROWID;   -- members of members, with offsets from the outermost.
                                            -- Of an array of structs, only the first element is here, and `[]` stands for all of them
-- `source` is who set the signature: USER_DEFINED, AI, IMPORTED, ANALYSIS or DEFAULT.
CREATE TABLE function (id INTEGER PRIMARY KEY REFERENCES record, address INTEGER, space TEXT, name TEXT NOT NULL, namespace TEXT, signature TEXT, source TEXT,    -- source: who set the signature
  name_source TEXT,                                                                     -- who set the name. NULL: the export is from before this field
  comment TEXT, c TEXT, c_error TEXT, size INTEGER, instructions INTEGER, complexity INTEGER, stack INTEGER, external INTEGER NOT NULL, library TEXT,
  thunk_of TEXT, return_type INTEGER REFERENCES type);
CREATE TABLE object (id INTEGER PRIMARY KEY REFERENCES record, kind TEXT NOT NULL CHECK (kind IN ('global', 'string')), address INTEGER, space TEXT, name TEXT,
  section TEXT, type INTEGER REFERENCES type, size INTEGER, value TEXT);
CREATE TABLE variable (function INTEGER NOT NULL REFERENCES function, role TEXT NOT NULL CHECK (role IN ('parameter', 'local')), n INTEGER NOT NULL, name TEXT,
  type INTEGER REFERENCES type, storage TEXT, source TEXT, comment TEXT, PRIMARY KEY (function, role, n)) WITHOUT ROWID;
CREATE TABLE constant (function INTEGER NOT NULL REFERENCES function, value INTEGER NOT NULL, unsigned INTEGER NOT NULL,
  count INTEGER NOT NULL, PRIMARY KEY (function, value, unsigned)) WITHOUT ROWID;       -- 0x80 in one byte is -128 as value and 128 as unsigned
CREATE TABLE comment (function INTEGER NOT NULL REFERENCES function, site INTEGER, type TEXT, text TEXT NOT NULL);
CREATE TABLE enum_value (type INTEGER NOT NULL REFERENCES type, name TEXT NOT NULL, value INTEGER, comment TEXT, PRIMARY KEY (type, name)) WITHOUT ROWID;
CREATE TABLE field (object INTEGER NOT NULL REFERENCES object, offset INTEGER NOT NULL, path TEXT NOT NULL, type TEXT, size INTEGER, value TEXT,
  PRIMARY KEY (object, path, offset)) WITHOUT ROWID;                                    -- what a global holds

-- Links ---------------------------------------------------------------------------------------------------------
-- `target` says what is known: linked (the record is here), not_exported (its kind was not asked for), no_record, unknown (Ghidra does not know).
CREATE TABLE call (caller INTEGER NOT NULL REFERENCES function, n INTEGER NOT NULL, site INTEGER, callee INTEGER REFERENCES function,
  space TEXT, address INTEGER, name TEXT, target TEXT NOT NULL CHECK (target IN ('linked', 'no_record', 'unknown')),   -- name: only without a link
  CHECK ((target = 'linked') = (callee IS NOT NULL)),
  PRIMARY KEY (caller, n)) WITHOUT ROWID;
CREATE TABLE reference (site INTEGER, function INTEGER REFERENCES function, type TEXT NOT NULL, object INTEGER REFERENCES object,
  to_function INTEGER REFERENCES function, address INTEGER, space TEXT, offset INTEGER, target TEXT NOT NULL CHECK (target IN ('linked', 'not_exported', 'no_record')), 
  CHECK ((target = 'linked') = (coalesce(object, to_function) IS NOT NULL)));
CREATE TABLE function_range (function INTEGER NOT NULL REFERENCES function, space TEXT, first INTEGER NOT NULL, last INTEGER NOT NULL,
  PRIMARY KEY (function, first)) WITHOUT ROWID;
-- How much of the memory use of a function is known. Without a row of `complete`, an empty answer proves nothing.
CREATE TABLE memory_cover (function INTEGER PRIMARY KEY REFERENCES function, status TEXT NOT NULL, unknown_places INTEGER NOT NULL);
CREATE TABLE pointer (object INTEGER NOT NULL REFERENCES object, path TEXT NOT NULL, function INTEGER REFERENCES function, target INTEGER REFERENCES object,
  PRIMARY KEY (object, path)) WITHOUT ROWID;                                           -- a table of functions or messages
CREATE TABLE memory_use (id INTEGER PRIMARY KEY, function INTEGER NOT NULL REFERENCES function, site INTEGER NOT NULL,
  base TEXT NOT NULL,                       -- parameter, global, result (of a call), loaded (from memory)
  pointer INTEGER,                          -- the same number for each use of the same pointer in a function. NULL: which one is not known
  parameter INTEGER, type INTEGER REFERENCES type,
  object INTEGER REFERENCES object, address INTEGER,       -- of a global: the variable or text, and the place itself
  offset INTEGER,                           -- from the start of the struct or variable. In an array of structs, the place in the first element
  place INTEGER,                            -- from the pointer itself. The struct can start before or after that
  width INTEGER,
  indexed INTEGER NOT NULL,                 -- 1: with an index or in a loop, so it also touches places after this one
  -- What was seen. Both can be 1 at one site.
  reads INTEGER NOT NULL, writes INTEGER NOT NULL, given TEXT CHECK (given IN ('passed', 'stored', 'returned')),
  -- What it means, or NULL. add: the old value of the same place plus or minus something is written. clear: zeros. copy: a library function fills it.
  operation TEXT CHECK (operation IN ('add', 'clear', 'copy')), delta INTEGER,         -- delta: only if it is a known number, with the sign that it has in this width
  value, callee INTEGER REFERENCES function, argument INTEGER,
  certain INTEGER NOT NULL,                 -- 0: the pointer has several possible targets, each has a row. Count accesses by site
  others INTEGER NOT NULL);                 -- 1: it can also point at places that are not known
-- The variables that a use through a pointer touches (certain = 1) or can touch, as the export found by following the pointers.
CREATE TABLE pointer_object (use INTEGER NOT NULL REFERENCES memory_use, object INTEGER NOT NULL REFERENCES object, how TEXT NOT NULL,
  certain INTEGER NOT NULL, PRIMARY KEY (use, object)) WITHOUT ROWID;
-- The variables that hold the pointer. The use touches what `path` in the variable points to, not the variable. `next->+0x8`: the
-- pointer that is 8 bytes after where `next` points.
CREATE TABLE behind_object (use INTEGER NOT NULL REFERENCES memory_use, object INTEGER NOT NULL REFERENCES object, path TEXT NOT NULL,
  certain INTEGER NOT NULL, PRIMARY KEY (use, object, path)) WITHOUT ROWID;
CREATE TABLE instruction_text (id INTEGER PRIMARY KEY, mnemonic TEXT NOT NULL, text TEXT NOT NULL UNIQUE);
CREATE TABLE instruction (address INTEGER NOT NULL, space TEXT NOT NULL DEFAULT '', function INTEGER NOT NULL REFERENCES function, size INTEGER NOT NULL,
  text INTEGER NOT NULL REFERENCES instruction_text, PRIMARY KEY (address, space)) WITHOUT ROWID;
CREATE VIRTUAL TABLE words USING fts5(name, signature, comment, string, number, code, content='', tokenize='unicode61');   -- rowid is the id of the record

CREATE INDEX function_name ON function (name);          CREATE INDEX function_address ON function (address);
CREATE INDEX object_address ON object (address);        CREATE INDEX object_name ON object (name);
CREATE INDEX call_callee ON call (callee, site);        CREATE INDEX function_range_first ON function_range (first, last);
CREATE INDEX pointer_object_object ON pointer_object (object);
CREATE INDEX behind_object_object ON behind_object (object);
CREATE INDEX reference_to_function ON reference (to_function) WHERE to_function IS NOT NULL;
CREATE INDEX layout_owner ON layout (owner, member);
CREATE INDEX reference_object ON reference (object);    CREATE INDEX reference_function ON reference (function);
CREATE INDEX reference_site ON reference (site);        CREATE INDEX pointer_function ON pointer (function);
CREATE INDEX pointer_target ON pointer (target);        CREATE INDEX memory_use_type ON memory_use (type, offset);
CREATE INDEX memory_use_object ON memory_use (object);  CREATE INDEX memory_use_function ON memory_use (function, parameter);
CREATE INDEX memory_use_pointer ON memory_use (pointer);  CREATE INDEX memory_use_offset ON memory_use (offset, width) WHERE type IS NULL;
CREATE INDEX instruction_function ON instruction (function);
CREATE INDEX record_address ON record (address);         CREATE INDEX record_name ON record (name);
CREATE INDEX constant_value ON constant (value);         CREATE INDEX constant_unsigned ON constant (unsigned);
CREATE INDEX field_path ON field (path);
CREATE INDEX variable_type ON variable (type);

-- Views: the promised part. Tables can change under them ---------------------------------------------------------
-- `key` is the record of `function`, which stays the same in the next export. Two functions can have one name. A site in an overlay, a second
-- piece of code at the same address, begins with the name of the overlay, as the address of its function does.
CREATE VIEW calls AS SELECT c.caller AS caller_id, c.callee AS callee_id, a.name AS caller, coalesce(b.name, c.name) AS callee,
  CASE WHEN c.site IS NOT NULL THEN rtrim(r.address, '0123456789abcdef') || printf('%08x', c.site) END AS site,
  CASE WHEN c.address IS NOT NULL THEN coalesce(t.address, CASE c.space WHEN '' THEN '' ELSE c.space || '::' END || printf('%08x', c.address)) END AS address,
  c.target, r.key AS key FROM call c
  JOIN function a ON a.id = c.caller JOIN record r ON r.id = c.caller LEFT JOIN record t ON t.id = c.callee LEFT JOIN function b ON b.id = c.callee;
-- A function that a table or variable holds, or whose address some code takes, can be called without any call that names it.
CREATE VIEW held_functions AS SELECT f.id AS function_id, f.name AS function, o.name AS held_by, p.path FROM pointer p
  JOIN function f ON f.id = p.function JOIN object o ON o.id = p.object
  UNION ALL SELECT f.id, f.name, g.name, CASE WHEN r.site IS NOT NULL THEN 'code at ' || coalesce(rtrim(e.address, '0123456789abcdef'), '') || printf('%08x', r.site) END FROM reference r JOIN function f ON f.id = r.to_function
  LEFT JOIN function g ON g.id = r.function LEFT JOIN record e ON e.id = r.function;
-- Each place that touches a member, also when the struct is a part of a larger one. `use` is the same number where one instruction touches several members.
-- whole: 0 if only some bytes of the member are touched, so a clear of one byte does not look like a clear of the member.
CREATE VIEW member_uses AS SELECT u.id AS use, t.name AS struct, l.member, l.path, x.name AS of, u.reads, u.writes, u.given, u.operation, u.delta, u.certain,
  u.offset <= l.offset AND u.offset + coalesce(u.width, 0) >= l.offset + l.size AS whole, f.name AS function, rtrim(r.address, '0123456789abcdef') || printf('%08x', u.site) AS site,
  g.name AS given_to, u.argument, u.width AS bytes, o.name AS object, r.key AS key FROM layout l JOIN type t ON t.id = l.owner JOIN type x ON x.id = l.type
  JOIN memory_use u ON u.type = l.type AND u.offset < l.offset + max(l.size, 1) AND u.offset + max(coalesce(u.width, 1), 1) > l.offset
  JOIN function f ON f.id = u.function JOIN record r ON r.id = u.function LEFT JOIN function g ON g.id = u.callee LEFT JOIN object o ON o.id = u.object;
CREATE VIEW pointer_uses AS SELECT o.name AS object, p.use, p.how, p.certain, f.name AS function, rtrim(r.address, '0123456789abcdef') || printf('%08x', u.site) AS site, u.reads, u.writes, u.operation,
  r.key AS key  FROM pointer_object p JOIN object o ON o.id = p.object JOIN memory_use u ON u.id = p.use JOIN function f ON f.id = u.function JOIN record r ON r.id = u.function;
CREATE VIEW behind_uses AS SELECT o.name AS object, p.path, p.use, p.certain, f.name AS function, rtrim(r.address, '0123456789abcdef') || printf('%08x', u.site) AS site, u.offset, u.reads, u.writes,
  u.operation, r.key AS key FROM behind_object p JOIN object o ON o.id = p.object JOIN memory_use u ON u.id = p.use JOIN function f ON f.id = u.function JOIN record r ON r.id = u.function;
-- Where a text is used, and what it is handed to. A text can start inside another one that ends the same.
-- The offset counts bytes. Ghidra reads each byte of a plain string as one letter. NULL: the pointer is inside a letter.
CREATE VIEW messages AS SELECT CASE WHEN t.name LIKE '%unicode32%' THEN substr(s.value, u.offset / 4 + 1) WHEN t.name LIKE '%unicode%'
  THEN substr(s.value, u.offset / 2 + 1) WHEN t.name NOT LIKE '%utf8%' THEN substr(s.value, u.offset + 1)
  WHEN hex(substr(CAST(s.value AS BLOB), u.offset + 1, 1)) NOT BETWEEN '80' AND 'BF' THEN CAST(substr(CAST(s.value AS BLOB), u.offset + 1) AS TEXT) END AS message, f.name AS function, g.name AS handed_to, u.argument, rtrim(r.address, '0123456789abcdef') || printf('%08x', u.site) AS site,
  r.key AS key  FROM memory_use u JOIN object s ON s.id = u.object AND s.kind = 'string' JOIN function f ON f.id = u.function JOIN record r ON r.id = f.id LEFT JOIN function g ON g.id = u.callee
  LEFT JOIN type t ON t.id = s.type WHERE u.given = 'passed';
-- The same through helper functions, up to 4 calls deep: who hands the struct, or a part of it, to a function that then uses the member.
-- The argument decides which struct it is.
CREATE VIEW member_uses_through AS WITH RECURSIVE handed(first, first_site, type, function, parameter, base, depth) AS (
  SELECT function, site, type, callee, argument, offset, 1 FROM memory_use WHERE given = 'passed' AND type IS NOT NULL AND callee IS NOT NULL
  UNION SELECT h.first, h.first_site, h.type, u.callee, u.argument, h.base + u.place, h.depth + 1 FROM handed h
    JOIN memory_use u ON u.function = h.function AND u.parameter = h.parameter AND u.given = 'passed' AND u.callee IS NOT NULL WHERE h.depth < 4)
SELECT t.name AS struct, l.member, l.path, u.id AS use, u.reads, u.writes, u.operation, u.delta, f.name AS function, rtrim(r.address, '0123456789abcdef') || printf('%08x', h.first_site) AS handed_at,
  h.parameter AS argument, g.name AS used_in, rtrim(q.address, '0123456789abcdef') || printf('%08x', u.site) AS site, h.depth, r.key AS key, q.key AS used_in_key
  FROM layout l JOIN type t ON t.id = l.owner JOIN handed h ON h.type = l.type
  JOIN memory_use u ON u.function = h.function AND u.parameter = h.parameter AND u.given IS NULL
    AND h.base + u.place < l.offset + max(l.size, 1) AND h.base + u.place + max(coalesce(u.width, 1), 1) > l.offset
  JOIN function f ON f.id = h.first JOIN function g ON g.id = u.function JOIN record r ON r.id = h.first JOIN record q ON q.id = u.function;
-- One answer where some structs are known and some are not. `sure` is not a promise that a row is right:
--   typed: Ghidra gives this pointer the struct. fits: no struct is given, but every use of the same pointer is the start and width of one of its members.
--   offset: only this place agrees. `places` counts the different places that the same pointer is used at.
-- `key`, `snapshot` and `rules` are what a claim needs with it, so that nobody takes it for one about another export or older rules.
CREATE VIEW member_answers AS SELECT a.*, p.snapshot, p.rules FROM program p, (
  SELECT m.use, m.struct, m.member, m.path, m.of, m.reads, m.writes, m.operation, m.delta, m.whole, m.certain, m.function, m.site, 'typed' AS sure, NULL AS places, m.key AS key
    FROM member_uses m WHERE m.given IS NULL
  UNION ALL SELECT u.id, t.name, l.member, l.path, x.name, u.reads, u.writes, u.operation, u.delta, 1, u.certain, f.name, rtrim(r.address, '0123456789abcdef') || printf('%08x', u.site), CASE WHEN u.pointer IS NULL OR EXISTS (
      SELECT 1 FROM memory_use o WHERE o.pointer = u.pointer AND o.given IS NULL AND NOT EXISTS (
        SELECT 1 FROM layout m WHERE m.type = l.type AND m.offset = o.offset AND m.size = o.width)) THEN 'offset' ELSE 'fits' END,
      (SELECT max(1, count(DISTINCT o.offset)) FROM memory_use o WHERE o.pointer = u.pointer AND o.given IS NULL), r.key
    FROM layout l JOIN type t ON t.id = l.owner JOIN type x ON x.id = l.type
    JOIN memory_use u ON u.type IS NULL AND u.offset = l.offset AND u.width = l.size AND u.given IS NULL AND u.base IN ('parameter', 'loaded', 'result')
    JOIN function f ON f.id = u.function JOIN record r ON r.id = u.function) a;
-- Uses of a known struct at a place where it has no member: a hole in its definition, a neighbour in an array, or a wrong type.
CREATE VIEW unplaced_uses AS SELECT t.name AS struct, u.offset, u.width, u.reads, u.writes, f.name AS function, rtrim(r.address, '0123456789abcdef') || printf('%08x', u.site) AS site, r.key AS key
  FROM memory_use u JOIN type t ON t.id = u.type JOIN function f ON f.id = u.function JOIN record r ON r.id = u.function
  WHERE t.class IN ('structure', 'union') AND NOT EXISTS (SELECT 1 FROM layout l WHERE l.type = u.type
    AND l.offset < u.offset + max(coalesce(u.width, 1), 1) AND l.offset + max(l.size, 1) > u.offset);
-- What to keep with a claim about this program, so that it never points at another analysis without a word.
CREATE VIEW citation AS SELECT r.id, p.snapshot, r.key, p.rules FROM record r, program p;
-- What the export does not have, and why.
CREATE VIEW gap AS SELECT kind, key, name, address, status, stage, error, message FROM record WHERE status <> 'complete'
  UNION ALL SELECT 'function', r.key, f.name, r.address, 'not_decompiled', 'decompile', NULL, f.c_error FROM function f JOIN record r ON r.id = f.id
  WHERE r.status = 'complete' AND f.c IS NULL AND NOT f.external;
-- Usable C that a later export of the same program lost. `changes FILE KEY` prints it. until: the export that lost it.
CREATE VIEW kept_c AS SELECT r.key, r.name, e.run, x.created AS until, x.label FROM earlier_c e JOIN record r ON r.id = e.function JOIN export_run x ON x.id = e.run;
-- What each export changed by hand, by an agent or by an analysis. Without the records that only follow from it.
CREATE VIEW changes AS SELECT r.id AS run, r.created, r.label, c.key, c.what, c.old_name, c.new_name, c.old_source, c.new_source,
  c.person AS replaces_a_person FROM change c JOIN export_run r ON r.id = c.run WHERE c.markup;
