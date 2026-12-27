import { useCallback, useEffect, useState, type ReactNode } from "react";
import { call, type Bug, type Found, type Gap, type Overview, type Part, type Problem, type Scale } from "./api";

/** The page is made of parts, and each says itself when SPT gave no answer for it. */
function Missing({ problem }: { problem: Problem }) {
  return (
    <p className="missing" role="alert" data-show="missing">
      <strong>No answer from SPT here.</strong> {problem.message} <code>{problem.code}</code>
    </p>
  );
}

function Show<T>({ part, children }: { part: Part<T>; children: (data: T) => ReactNode }) {
  return part.error ? <Missing problem={part.error} /> : <>{children(part.data as T)}</>;
}

function Gaps({ gaps }: { gaps: Gap[] }) {
  if (!gaps.length) return null;
  return (
    <ul className="gaps">
      {gaps.map((gap) => (
        <li key={gap.code + gap.message} data-show="gap" data-code={gap.code}>
          {gap.message}
        </li>
      ))}
    </ul>
  );
}

function Section({ title, from, children }: { title: string; from: string; children: ReactNode }) {
  return (
    <section>
      <h3>
        {title} <span className="from">{from}</span>
      </h3>
      {children}
    </section>
  );
}

function Pips({ name, scale }: { name: string; scale: Scale }) {
  return (
    <span className={`pips score-${scale.score}`} title={scale.why}>
      <span className="pips-name">{name}</span>
      <span aria-hidden="true">
        {[1, 2, 3].map((step) => (
          <i key={step} className={step <= scale.score ? "on" : ""} />
        ))}
      </span>
      <b>{scale.score}/3</b>
      {scale.basis === "guess" && <em>guess</em>}
    </span>
  );
}

// ------------------------------------------------------------------ the top: what went through SPT

function Steps({ overview }: { overview: Overview }) {
  const { program, replay, store, search, source, repository } = overview;
  const steps: [string, string, Part<ReactNode>][] = [
    ["source", "Source", of(repository, (row) => (row ? <code>{row.commit.slice(0, 12)}</code> : "not in the projects folder"))],
    ["replay", "Replay", of(replay, (data) => `${data.crashed} of ${data.inputs} inputs crash`)],
    ["store", "Bug store", of(store, (data) => `${overview.bugs.length} bugs, ${data.cursor} writes`)],
    ["export", "Ghidra export", of(program, (data) => `${data.functions} functions`)],
    ["search", "Search", of(search, (data) => `${data.state}, ${data.collections.length} collections`)],
    ["trace", "Source server", of(source, (data) => data.state)],
  ];
  return (
    <ol className="steps">
      {steps.map(([id, name, part]) => (
        <li key={id} className={part.error ? "broken" : ""} title={part.error?.message}>
          <span>{name}</span>
          <b data-show={`step-${id}`}>{part.error ? "no answer" : part.data}</b>
        </li>
      ))}
    </ol>
  );
}

function of<T>(part: Part<T>, text: (data: T) => ReactNode): Part<ReactNode> {
  return part.error ? part : { data: text(part.data as T), error: null };
}

// ------------------------------------------------------------------ one bug

const day = (time: string) => new Date(time).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });
const mebibytes = (bytes: number) => (bytes < 1 << 20 ? "under 1 MiB" : `${Math.round(bytes / (1 << 20))} MiB`);

function BugPage({ id, version }: { id: string; version: number }) {
  // `version` goes up with each look for new data. Until the answer to the last one is here, the page says that it is busy.
  const [shown, setShown] = useState<{ version: number; bug: Bug | null; failed: string } | null>(null);
  useEffect(() => {
    let current = true;
    call<Bug>(`/api/bugs/${encodeURIComponent(id)}`).then(
      (bug) => current && setShown({ version, bug, failed: "" }),
      (error: Error) => current && setShown({ version, bug: null, failed: error.message }),
    );
    return () => {
      current = false;
    };
  }, [id, version]);
  if (!shown) return <p className="wait">Asking SPT…</p>;
  if (!shown.bug) return <Missing problem={{ code: "NO_BUG", message: shown.failed }} />;
  const bug = shown.bug;
  const { what, scores, so_what, not_known, triage, reachability } = bug.record;
  const memory = what.memory;
  return (
    <article data-bug={bug.key} aria-busy={shown.version !== version}>
      {bug.merged_from.length > 0 && (
        <p className="note" data-show="merged">
          The bug that you asked for was merged into this one.
        </p>
      )}
      <header>
        <span className={`haste ${so_what.haste}`} data-show="haste">
          {so_what.haste}
        </span>
        <h2 data-show="title">{what.title}</h2>
        <p className="so-what" data-show="so-what">
          {so_what.line}
        </p>
        <div className="scales">
          <p data-show="bad">
            <Pips name="How bad" scale={scores.bad} /> {scores.bad.why}
          </p>
          <p data-show="easy">
            {/* Nobody checked who can reach this, so the number in the record says nothing yet. */}
            {reachability.verdict === "unknown" ? (
              <span className="pips">
                <span className="pips-name">How easy</span> <b>not yet known</b>
              </span>
            ) : (
              <Pips name="How easy" scale={scores.easy} />
            )}{" "}
            {scores.easy.why}
          </p>
        </div>
      </header>

      <Section title="Where it is" from="bug store">
        <p>
          <b data-show="function">{what.function ?? "unknown function"}</b>{" "}
          {what.location && (
            <code data-show="place">
              {what.location.file}:{what.location.line_start}
            </code>
          )}
        </p>
        {what.source && <pre data-show="source">{what.source}</pre>}
        {memory?.requested_bytes != null && (
          <p data-show="memory">
            Asks for {mebibytes(memory.requested_bytes)}.{" "}
            {memory.committed_bytes == null
              ? "How much of it is really used was not measured."
              : `Really uses ${mebibytes(memory.committed_bytes)}, measured on ${memory.measured_on}.`}
          </p>
        )}
      </Section>

      <Section title="Inputs that crash it" from="replay">
        <Show part={bug.replays}>
          {(rows) =>
            rows.length ? (
              rows.map((row) => (
                <details key={row.input}>
                  <summary>
                    <b data-show="input">{row.input}</b>{" "}
                    <span className={row.status}>{row.status === "still_repro" ? "still crashes" : row.status}</span>{" "}
                    <code className="hash">{row.sha256.slice(0, 12)}</code>
                  </summary>
                  <p>What ran:</p>
                  <pre data-show="command">{row.command}</pre>
                  <pre data-show="report">{row.report}</pre>
                </details>
              ))
            ) : (
              <p>This replay has no input for this bug. Triage: {triage.found_by}.</p>
            )
          }
        </Show>
      </Section>

      <Section title="In the program" from="Ghidra export">
        <Show part={bug.code}>
          {(code) => (
            <>
              <p>
                <code data-show="address">{code.address}</code>, called by{" "}
                <span data-show="callers">{code.callers.join(", ") || "nobody"}</span>
                {code.grade !== "good" && <em> · the C is graded {code.grade ?? "unknown"}</em>}
              </p>
              <pre data-show="code">{code.c ?? "Ghidra gave no C for this function."}</pre>
            </>
          )}
        </Show>
      </Section>

      <Section title="Leads to" from="search">
        <Show part={bug.links}>
          {({ links, gaps }) => (
            <>
              <ul className="links">
                {links.map((link) => (
                  <li key={link.collection + link.where}>
                    <code data-show="link">{link.where}</code> <span className={link.certainty}>{link.certainty}</span>
                    <small>{link.because?.join("; ")}</small>
                  </li>
                ))}
              </ul>
              {!links.length && <p>The search has no link for this function.</p>}
              <Gaps gaps={gaps} />
            </>
          )}
        </Show>
      </Section>

      <Section title="Not known" from="bug store">
        <Gaps gaps={not_known} />
        {!not_known.length && <p>The record names nothing that is missing.</p>}
      </Section>

      <Section title="History" from="bug store">
        <Show part={bug.history}>
          {(rows) => (
            <ol className="history">
              {rows.map((row) => (
                <li key={row.at + row.what + row.label} data-show="change">
                  <b>{row.what}</b> by {row.who}
                  {row.why && <>: {row.why}</>} <time dateTime={row.at}>{day(row.at)}</time>
                </li>
              ))}
            </ol>
          )}
        </Show>
      </Section>
    </article>
  );
}

// ------------------------------------------------------------------ the search

function Search({ query }: { query: string }) {
  const [found, setFound] = useState<Found | null>(null);
  useEffect(() => {
    let current = true;
    call<Found>(`/api/search?q=${encodeURIComponent(query)}`).then(
      (reply) => current && setFound(reply),
      (error: Error) => current && setFound({ data: null, error: { code: "SITE_ERROR", message: error.message } }),
    );
    return () => {
      current = false;
    };
  }, [query]);
  if (!found) return <p className="wait">Searching for {query}…</p>;
  return (
    <article>
      <header>
        <h2>Search for “{query}”</h2>
      </header>
      <Show part={found}>
        {({ status, hits, gaps }) => (
          <>
            {!hits.length && (
              <p data-show="no-hits">
                {status === "empty"
                  ? "SPT has nothing with these words."
                  : "SPT found nothing, but could not look at everything."}
              </p>
            )}
            <ul className="hits">
              {hits.map((hit) => (
                <li key={hit.evidence}>
                  <b data-show="hit">{hit.name}</b> <span className="kind">{hit.kind.replace("_", " ")}</span>{" "}
                  <code>{hit.address ?? (hit.path ? `${hit.path}:${hit.line}` : "")}</code> <small>{hit.collection}</small>
                  {hit.excerpts.slice(0, 1).map((line) => (
                    <pre key={line.text}>{line.text}</pre>
                  ))}
                </li>
              ))}
            </ul>
            <Gaps gaps={gaps} />
          </>
        )}
      </Show>
    </article>
  );
}

// ------------------------------------------------------------------ the page

const place = () => {
  const [kind, ...rest] = location.hash.slice(1).split("/");
  return { kind, value: decodeURIComponent(rest.join("/")) };
};

export default function App() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [problem, setProblem] = useState<Problem | null>(null);
  const [news, setNews] = useState("");
  const [version, setVersion] = useState(0);
  const [where, setWhere] = useState(place);
  const load = useCallback(
    () =>
      call<Overview>("/api/overview").then(setOverview, (error: Error) =>
        setProblem({ code: "SITE_ERROR", message: error.message }),
      ),
    [],
  );
  useEffect(() => {
    void load();
    const move = () => setWhere(place());
    addEventListener("hashchange", move);
    return () => removeEventListener("hashchange", move);
  }, [load]);

  async function look() {
    setNews("");
    const reply = await call<Part<{ changed: unknown[]; since: number; cursor: number }>>("/api/look", "POST").catch(
      (error: Error) => ({ data: null, error: { code: "SITE_ERROR", message: error.message } }),
    );
    setProblem(reply.error);
    await load();
    setVersion((old) => old + 1);
    if (reply.data) setNews(reply.data.changed.length ? `${reply.data.changed.length} changed` : "Nothing new");
  }

  if (!overview) return problem ? <Missing problem={problem} /> : <p className="wait">Asking SPT…</p>;
  const { program, bugs } = overview;
  const chosen = where.kind === "bug" ? where.value : bugs[0]?.key;
  return (
    <>
      <header className="top">
        <div>
          <h1 data-show="program">{program.data?.name ?? "No program"}</h1>
          <code data-show="sha256">{program.data?.sha256}</code>
        </div>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            const query = String(new FormData(event.currentTarget).get("q")).trim();
            if (query) location.hash = `search/${encodeURIComponent(query)}`;
          }}
        >
          <input
            name="q"
            type="search"
            aria-label="Search the program, its source and documents"
            placeholder="Search everything"
          />
          <button>Search</button>
        </form>
      </header>
      <Steps overview={overview} />
      {program.error ? (
        <Missing problem={program.error} />
      ) : (
        <p className="headline" data-show="headline">
          {program.data.headline}
        </p>
      )}
      {problem && <Missing problem={problem} />}
      <main>
        <nav aria-label="Bugs">
          <div className="nav-head">
            <h2>{bugs.length} bugs</h2>
            <button onClick={() => void look()}>Look for new data</button>
            <span role="status" data-show="news">
              {news}
            </span>
          </div>
          <ul>
            {bugs.map((bug) => (
              <li key={bug.key}>
                <a
                  href={`#bug/${bug.key}`}
                  aria-current={where.kind !== "search" && bug.key === chosen ? "true" : undefined}
                  data-show="bug"
                  data-key={bug.key}
                >
                  <span className={`haste ${bug.haste}`}>{bug.haste}</span>
                  <b>{bug.function ?? bug.title}</b>
                  <span className="kind">{bug.kind.replace("-", " ")}</span>
                  <Pips name="Bad" scale={bug.bad} />
                  <code>{bug.place}</code>
                </a>
              </li>
            ))}
          </ul>
          {!bugs.length && (
            <p data-show="no-bugs">
              {overview.look ? "SPT's bug store has no bugs." : "This site has not looked into SPT's bug store yet."}
            </p>
          )}
        </nav>
        {where.kind === "search" ? (
          <Search key={where.value} query={where.value} />
        ) : (
          chosen && <BugPage key={chosen} id={chosen} version={version} />
        )}
      </main>
    </>
  );
}
