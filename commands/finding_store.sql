-- The finding store: one versioned record per bug, with its history. Runs on SQLite 3.26 (Rocky Linux 8), so no FILTER.
-- A record is an spt.finding/1 (schemas/answers/spt.finding.1.json), kept as JSON text; findings are small, so they are not compressed.
-- The crash key is only a hint: it is kept so a new crash can be offered to the right record, never as an automatic dedup.
-- Merge and split are person-driven. Old verdicts are kept with who changed them and why, like the Ghidra export history.

CREATE TABLE store (version INTEGER NOT NULL, created TEXT NOT NULL);   -- one row: the store's own format version

-- One row per bug. `key` is the stable identity. The lifted-out columns are for listing and sorting; `record` is the whole truth.
CREATE TABLE finding (
  key TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  haste TEXT NOT NULL CHECK (haste IN ('emergency', 'soon', 'normal', 'none')),   -- the current verdict word
  bad INTEGER NOT NULL, easy INTEGER NOT NULL,
  where_ TEXT NOT NULL,                     -- product, library, harness, environment, unknown
  kind TEXT NOT NULL,
  private INTEGER NOT NULL DEFAULT 1,       -- private by default; a person opens it
  accepted INTEGER NOT NULL DEFAULT 0,      -- 1 when a project rule marked it accepted and quiet (finding-rules.toml);
                                            -- the full record (with the rule, reason and who/since/until) is in `record`.
                                            -- The row is always kept: accepted collapses a finding, never deletes it.
  merged_into TEXT,                         -- set when this bug was merged into another: its key. The row
                                            -- stays as a redirect so a saved key still resolves, never "no finding".
  created TEXT NOT NULL, updated TEXT NOT NULL,
  record TEXT NOT NULL                      -- the whole spt.finding/1, JSON
) WITHOUT ROWID;

-- A crash key points at a finding. Several keys can point at one finding (a merge); one bug can be split into two findings.
-- A hint for offering a new crash to the right record, never proof that two crashes are one bug.
CREATE TABLE crash_key (
  version TEXT NOT NULL, value TEXT NOT NULL,
  finding TEXT NOT NULL REFERENCES finding,
  PRIMARY KEY (version, value)
) WITHOUT ROWID;

-- History. Every write is a run, with who did it and why. The old record is kept whole, so no verdict is lost.
CREATE TABLE finding_run (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL,
  who TEXT NOT NULL,                         -- the person or agent that wrote it
  why TEXT,                                  -- their words for the change
  label TEXT
);

CREATE TABLE change (
  run INTEGER NOT NULL REFERENCES finding_run,
  key TEXT NOT NULL,
  what TEXT NOT NULL CHECK (what IN ('added', 'changed', 'merged', 'split', 'reopened', 'removed')),
  old_haste TEXT, new_haste TEXT,
  old TEXT,                                  -- the whole old record as JSON, or NULL if there was none
  PRIMARY KEY (run, key)
) WITHOUT ROWID;

CREATE INDEX finding_haste ON finding (haste);
CREATE INDEX crash_key_finding ON crash_key (finding);
CREATE INDEX change_key ON change (key);
