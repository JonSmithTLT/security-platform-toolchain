import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import { releases, validate } from "./choice.mjs";
import "./style.css";

function Inspector() {
  const [id, select] = useState("compass");
  const [busy, setBusy] = useState(false);
  const [record, show] = useState(null);
  const [failed, fail] = useState(false);

  function reset() {
    show(null);
    fail(false);
  }

  async function lookup(event) {
    event.preventDefault();
    if (busy) return;
    reset();
    setBusy(true);
    try {
      const response = await fetch(`/${id}.json`);
      if (!response.ok) throw new Error();
      show(validate(id, await response.json()));
    } catch {
      fail(true);
    } finally {
      setBusy(false);
    }
  }

  return <>
    <header><strong>SPT</strong> / Offline sample</header>
    <h1>Release inspector</h1>
    <p>Compare the build and source for two products at version 1.8.</p>
    <form onSubmit={lookup}>
      <label htmlFor="release">Release</label>
      <select id="release" value={id} disabled={busy}
              onChange={event => { reset(); select(event.target.value); }}>
        {Object.entries(releases).map(([key, label]) =>
          <option key={key} value={key}>{label}</option>)}
      </select>
      <button disabled={busy}>Show details</button>
    </form>
    <section aria-live="polite" aria-busy={busy}>
      {busy && <p>Opening {releases[id]}…</p>}
      {failed && <p role="alert">Could not verify {releases[id]}.</p>}
      {record && <article data-release={record.id}>
        <h2>{record.release} / build {record.build}</h2>
        <cite>{record.source} · revision {record.revision}</cite>
      </article>}
    </section>
    <footer>UI build <code>{import.meta.env.VITE_BUILD_ID}</code></footer>
  </>;
}

createRoot(document.getElementById("root")).render(<Inspector />);
