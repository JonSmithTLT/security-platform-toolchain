// The server of the sample site. It uses only what comes with Node, so it runs in the frontend image without npm.
//
// It does what a site beside SPT does: it asks SPT's servers over HTTP, reads the bug store and the SQLite file of a
// Ghidra export without changing them, and keeps a copy of the bugs in a database of its own. The browser talks only
// to this server and never sees the token.
//
// A part of SPT that does not answer is an error in its own section of the page. It is never shown as "nothing found".
/* global AbortSignal, URL, console, fetch, process */
import { createReadStream, existsSync, readFileSync, readdirSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

const HERE = dirname(fileURLToPath(import.meta.url));
const env = (name, fallback) => process.env[name] ?? fallback;
const HOST = env("HOST", "127.0.0.1"); // The site has no sign-in, so only this machine reaches it.
const PORT = Number(env("PORT", "8080"));
const SEARCH = env("SPT_SEARCH_URL", "http://127.0.0.1:8803");
const SOURCE = env("SPT_SOURCE_URL", "http://127.0.0.1:8801");
const HEADERS = env("SPT_HEADERS", "/spt/headers.json"); // headers.json of the setup, with the token
const STORE = env("SPT_STORE", "/spt/findings.db"); // the bug store
const EXPORT = env("SPT_EXPORT", "/spt/export"); // the folder of one export, with export.sqlite
const REPLAY = env("SPT_REPLAY", "/spt/replay"); // the output folder of one replay
const REPOSITORY = env("SPT_REPOSITORY", ""); // the name of the source in the search
const OWN = env("SITE_DATABASE", "/state/site.sqlite"); // the site's own copy
const STORE_VERSION = 2;
const EXPORT_VERSIONS = [3, 4]; // What this site reads is the same in all of them.

class Problem extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/** One section of the page: its data, or why there is none. */
async function part(work) {
  try {
    return { data: await work(), error: null };
  } catch (error) {
    return { data: null, error: { code: error.code ?? "SITE_ERROR", message: error.message } };
  }
}

/** Open somebody else's SQLite file, ask, and close it, so that its writer never waits long for this site. */
function look(file, version, work) {
  if (!existsSync(file)) throw new Problem("NO_FILE", `There is no ${file}.`);
  const db = new DatabaseSync(file, { readOnly: true, timeout: 5000 });
  try {
    db.exec("BEGIN"); // All questions see the same state.
    const found = version(db);
    if (!found.ok) throw new Problem("OTHER_VERSION", `${file} has tables of version ${found.is}, which this site doesn't know.`);
    return work(db);
  } finally {
    db.close();
  }
}

const inStore = (work) =>
  look(
    STORE,
    (db) => {
      const is = db.prepare("SELECT version FROM store").get()?.version;
      return { is, ok: is === STORE_VERSION };
    },
    work,
  );
const inExport = (work) =>
  look(
    join(EXPORT, "export.sqlite"),
    (db) => {
      const is = db.prepare("PRAGMA user_version").get().user_version;
      return { is, ok: EXPORT_VERSIONS.includes(is) };
    },
    work,
  );

/** Ask one of SPT's servers. The seven keys of the answer say all: docs/tasks/answers.md. */
async function ask(base, path, body) {
  const { Authorization } = JSON.parse(readFileSync(HEADERS, "utf8")); // Read each time, because it can be replaced.
  let reply;
  try {
    reply = await fetch(`${base}/v1/${path}`, {
      method: body ? "POST" : "GET",
      headers: { Authorization, "Content-Type": "application/json" },
      body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(60_000),
    });
  } catch (error) {
    throw new Problem("NO_ANSWER", `${base} does not answer: ${error.cause?.code ?? error.message}.`);
  }
  let answer;
  try {
    answer = await reply.json();
  } catch {
    throw new Problem("NO_JSON", `${base}/v1/${path} answered HTTP ${reply.status} without JSON.`);
  }
  if (answer.schema !== "spt.answer/1") throw new Problem("OTHER_FORM", `${base}/v1/${path} did not answer as spt.answer/1.`);
  if (answer.error) throw new Problem(answer.error.code, answer.error.message);
  return answer;
}

// ------------------------------------------------------------------ the site's own copy of the bugs

const own = new DatabaseSync(OWN);
own.exec(`CREATE TABLE IF NOT EXISTS bug (key TEXT PRIMARY KEY, merged_into TEXT, updated TEXT NOT NULL, record TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS look (cursor INTEGER NOT NULL, at TEXT NOT NULL, changed INTEGER NOT NULL)`);

const lastLook = () => own.prepare("SELECT cursor, at, changed FROM look ORDER BY rowid DESC LIMIT 1").get() ?? null;

/** Fetch only what changed in SPT's store since the last look, as "finding_store.py list --since" does. */
function copyNewBugs() {
  const since = lastLook()?.cursor ?? 0;
  const { cursor, rows } = inStore((db) => ({
    cursor: db.prepare("SELECT coalesce(max(id), 0) AS cursor FROM finding_run").get().cursor,
    rows: db
      .prepare(
        "SELECT key, merged_into, updated, record FROM finding WHERE key IN (SELECT key FROM change WHERE run > ?) ORDER BY key",
      )
      .all(since),
  }));
  if (cursor < since) throw new Problem("OTHER_STORE", "The bug store is older than this site's copy. Is it another store?");
  own.exec("BEGIN");
  try {
    for (const row of rows)
      own
        .prepare("INSERT OR REPLACE INTO bug (key, merged_into, updated, record) VALUES (?, ?, ?, ?)")
        .run(row.key, row.merged_into, row.updated, row.record);
    own.prepare("INSERT INTO look (cursor, at, changed) VALUES (?, ?, ?)").run(cursor, new Date().toISOString(), rows.length);
    own.exec("COMMIT");
  } catch (error) {
    if (own.isTransaction) own.exec("ROLLBACK"); // SQLite may have done it already, such as on a full disk.
    throw error;
  }
  return { since, cursor, changed: rows.map((row) => ({ key: row.key, merged_into: row.merged_into })) };
}

const HASTE = ["emergency", "soon", "normal", "none"];

function bugs() {
  return own
    .prepare("SELECT key, updated, record FROM bug WHERE merged_into IS NULL")
    .all()
    .map(({ key, updated, record }) => {
      const { what, scores, so_what } = JSON.parse(record);
      return {
        key,
        updated,
        title: what.title,
        kind: what.kind,
        function: what.function,
        place: what.location && `${what.location.file}:${what.location.line_start}`,
        haste: so_what.haste,
        bad: scores.bad,
        easy: scores.easy,
      };
    })
    .sort((a, b) => HASTE.indexOf(a.haste) - HASTE.indexOf(b.haste) || b.bad.score - a.bad.score || a.key.localeCompare(b.key));
}

// ------------------------------------------------------------------ what belongs to one bug

const replayFile = (name) => join(REPLAY, "results/replay-runner", name);

function replay() {
  const file = replayFile("normalized/replay-result.json");
  if (!existsSync(file)) throw new Problem("NO_FILE", `There is no ${file}.`);
  const result = JSON.parse(readFileSync(file, "utf8"));
  return result.results.map((row, at) => ({
    input: row.input,
    sha256: row.input_sha256,
    status: row.status,
    key: row.crash_key?.value ?? null,
    command: row.command,
    log: `raw/case-${String(at + 1).padStart(4, "0")}.stderr.log`,
  }));
}

/** The bug that has this one now, by the site's own copy. A merge can lead to a bug that was merged later. */
function now(key) {
  const passed = [];
  let row = own.prepare("SELECT * FROM bug WHERE key = ?").get(key);
  while (row?.merged_into && !passed.includes(row.key)) {
    passed.push(row.key);
    row = own.prepare("SELECT * FROM bug WHERE key = ?").get(row.merged_into);
  }
  return { row, passed };
}

/** The crash keys of a bug and of all that were merged into it. */
const crashKeys = (key) =>
  own
    .prepare("SELECT key, record FROM bug")
    .all()
    .filter((row) => now(row.key).row?.key === key)
    .map((row) => JSON.parse(row.record).what.crash_key?.value);

const historyOf = (key) =>
  inStore((db) =>
    db
      .prepare(
        `SELECT c.what, c.old_haste AS "from", c.new_haste AS "to", r.at, r.who, r.why, r.label
           FROM change c JOIN finding_run r ON r.id = c.run WHERE c.key = ? ORDER BY r.id`,
      )
      .all(key),
  );

function decompiled(name) {
  return inExport((db) => {
    const found = db
      .prepare(
        `SELECT f.name, r.address, f.c, t.grade FROM function f JOIN record r ON r.id = f.id
           LEFT JOIN trust t ON t.function = f.id WHERE f.name = ? AND NOT f.external`,
      )
      .all(name);
    if (found.length !== 1) throw new Problem("NOT_ONE_FUNCTION", `The export has ${found.length} functions named ${name}.`);
    const callers = db.prepare("SELECT DISTINCT caller FROM calls WHERE callee = ? ORDER BY caller").all(name);
    return { ...found[0], callers: callers.map((row) => row.caller) };
  });
}

/** Ask the search about the function: where it is in the program, and which source and documents it leads to. */
async function linked(name) {
  const program = inExport((db) => db.prepare("SELECT name, sha256 FROM program").get());
  const collection = `${program.name}@${program.sha256.slice(0, 12)}`;
  const answer = await ask(SEARCH, "search", { query: name, collection, kind: "function", field: "name" });
  const hit = answer.data.hits.find((row) => row.name === name);
  if (!hit) throw new Problem("NOT_FOUND", `The search has no function ${name} in ${collection}.`);
  return {
    address: hit.address,
    gaps: answer.gaps,
    links: hit.links.map(({ kind, where, collection, certainty, because }) => ({ kind, where, collection, certainty, because })),
  };
}

async function bug(key) {
  const { row, passed } = now(key);
  if (!row) return null;
  const record = JSON.parse(row.record);
  const name = record.what.function;
  const needsName = (work) => () => {
    if (!name) throw new Problem("NO_FUNCTION", "The record names no function.");
    return work(name);
  };
  const [replays, history, code, links] = await Promise.all([
    part(() => {
      const keys = crashKeys(row.key);
      return replay()
        .filter((item) => item.key && keys.includes(item.key))
        .map((item) => ({ ...item, report: readFileSync(replayFile(item.log), "utf8").slice(0, 20_000) }));
    }),
    part(() => historyOf(row.key)),
    part(needsName(decompiled)),
    part(needsName(linked)),
  ]);
  return { key: row.key, merged_from: passed, record, replays, history, code, links };
}

// ------------------------------------------------------------------ the overview

async function overview() {
  const [program, ran, store, search, source, repositories] = await Promise.all([
    part(() =>
      inExport((db) => ({
        ...db.prepare("SELECT name, sha256, size, verdict, headline FROM program").get(),
        ...db.prepare("SELECT count(*) AS functions FROM function WHERE NOT external").get(),
      })),
    ),
    part(() => {
      const rows = replay();
      return { inputs: rows.length, crashed: rows.filter((row) => row.status === "still_repro").length };
    }),
    part(() => inStore((db) => ({ cursor: db.prepare("SELECT coalesce(max(id), 0) AS n FROM finding_run").get().n }))),
    part(async () => {
      const health = await ask(SEARCH, "health");
      const { data, gaps } = await ask(SEARCH, "status", {});
      return { state: health.data.state, collections: data.collections.map((row) => row.collection), gaps };
    }),
    part(async () => ({ state: (await ask(SOURCE, "health")).data.state })),
    part(async () => {
      const { data } = await ask(SOURCE, "list_repositories", {});
      return data.repositories.find((row) => row.repository === REPOSITORY) ?? null;
    }),
  ]);
  return { program, replay: ran, store, search, source, repository: repositories, look: lastLook(), bugs: bugs() };
}

// ------------------------------------------------------------------ HTTP

const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };

async function route(method, url) {
  const path = url.pathname;
  if (method === "GET" && path === "/api/overview") return overview();
  if (method === "POST" && path === "/api/look") return part(copyNewBugs);
  if (method === "GET" && path === "/api/search") {
    const query = (url.searchParams.get("q") ?? "").trim();
    return part(async () => {
      const { status, gaps, data } = await ask(SEARCH, "search", { query, limit: 20 });
      return { status, gaps, matched: data.matched, hits: data.hits };
    });
  }
  if (method === "GET" && path.startsWith("/api/bugs/")) return bug(decodeURIComponent(path.slice("/api/bugs/".length)));
  return null;
}

createServer(async (request, response) => {
  const send = (code, body) => {
    response.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    response.end(JSON.stringify(body));
  };
  try {
    const url = URL.parse(request.url, "http://site");
    if (!url) return send(400, { error: { code: "BAD_ADDRESS", message: "This is not an address." } });
    if (url.pathname.startsWith("/api/")) {
      const body = await route(request.method, url);
      return body ? send(200, body) : send(404, { error: { code: "NOT_FOUND", message: "The site has nothing here." } });
    }
    const root = join(HERE, "dist");
    const known = readdirSync(root, { recursive: true }).map(String);
    const wanted = normalize(decodeURIComponent(url.pathname)).slice(1);
    const file = join(root, known.includes(wanted) && extname(wanted) ? wanted : "index.html");
    response.writeHead(200, {
      "Content-Type": TYPES[extname(file)] ?? "application/octet-stream",
      "Content-Security-Policy": "default-src 'self'",
    });
    createReadStream(file).pipe(response);
  } catch (error) {
    send(500, { error: { code: "SITE_ERROR", message: error.message } });
  }
}).listen(PORT, HOST, () => console.log(`The site is ready on port ${PORT}`));
