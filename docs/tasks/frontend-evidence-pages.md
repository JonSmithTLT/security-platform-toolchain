# Show a graph, code and notes on a web page

**Bottom line:** copy [three small pages](../../examples/evidence-app/) that work without internet: a graph whose lines go
around the boxes, code in the colors of its language with a comparison of two versions, and a note that a person edits and that stays Markdown.
Then give them your own data.

They need the image [`frontend`](../images/frontend.md).

## Try them

This copies the pages into SPT's folder, installs, tests and builds them without a network. It takes about 30 seconds.
Paste it in the repository folder:

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/evidence-app
mkdir -p $try
cp -Ru --backup=numbered examples/evidence-app/. requirements/frontend/package.json \
    requirements/frontend/package-lock.json $try
docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$try:$try" -w "$try" \
    registry.internal/security-platform/spt-frontend:latest \
    bash -c 'npm ci --offline --ignore-scripts && npm test && npm run build'
```

Then start its server, and open http://127.0.0.1:4173. Ctrl-C stops it.

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/evidence-app
docker run --rm -it --init --user "$(id -u):$(id -g)" -e HOME=/tmp -e HOST=0.0.0.0 \
    -v "$try:$try" -w "$try" -p 127.0.0.1:4173:4173 \
    registry.internal/security-platform/spt-frontend:latest \
    node server.mjs
```

The browser tests take about two minutes, and end with `106 passed`:

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/evidence-app
docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$try:$try" -w "$try" \
    registry.internal/security-platform/spt-frontend:latest \
    npx playwright test --reporter=list
```

To change the pages and see it at once, follow [work on a web app every day](frontend-develop.md).

## Give them your data

`api()` in `server.mjs` answers these addresses with the samples in `data/`. Put your data into this form there, or let your
own server do it:

| Address | Answer |
|---|---|
| `/api/graph` | `{"boxes": [{"id": "main", "group": "main.c", "fields": ["len"]}], "lines": [{"from": "main", "to": "cargo", "field": "len"}]}`. `group`, `fields` and `field` can be left out or `null`. Each `id` is there once. The page names a line to a box that is missing |
| `/api/code` | `{"name": "cargo.c", "text": "...", "before": "..."}`. The end of `name` says the language. `before` is the older version, for the comparison |
| `/api/note` | `{"text": "..."}` in Markdown. Save sends the same with `PUT` |

**For a new app, start from a copy of the folder.** You can delete `data/`, `test-data/` and `evidence.browser.cjs`. The last one
has checks that you can use again, such as `faults`, which finds lines that go through a box. `eslint.config.mjs` lists
each global of Node and the browser that the code uses, so add yours.

To take one part into an app that you have, copy its files from `src/`:

| Part | Files | Use |
|---|---|---|
| Graph | `GraphView.tsx`, `layout.ts` | `<GraphView graph={graph} />` |
| Code | `CodeView.tsx`, `code.ts`, `nonce.ts` | `<CodeView name="cargo.c" text={text} line={12} />` marks line 12 and shows it in the middle |
| Comparison | `CompareView.tsx`, `line-diff.ts`, `code.ts`, `nonce.ts` | `<CompareView name="cargo.c" before={old} after={text} />` |
| Note | `NoteEditor.tsx`, `note-format.ts`, `nonce.ts` | `<NoteEditor text={text} onSave={save} />`. `save` gets the Markdown and returns a promise. `name` is what the text box is called, for example for a screen reader. `onUnsaved` is optional, and hears `true` or `false` when there is unsaved text or none |

Take their styles in `app.css` along. A part starts anew when it gets another `key`, which `NoteEditor` needs when you
give it another note.

## The graph

ELK places the boxes and the corners of each line. React Flow draws them. The tests found no line that goes through a
foreign box, and no box on another, in graphs of up to **200 boxes and 400 lines**. For a larger graph the page says so
and asks before it draws. Show only the part around what the reader looks for: 200 boxes in one window are too small to
read, so the page starts at full size and the reader moves or zooms.

- **ELK runs in a worker**, so the page goes on answering while it works: about 1 second for 200 boxes. In the
  page itself, everything would stand still for that time.
- **Drawing comes after that and holds the page.** For 200 boxes that was up to 0.3 seconds with four cores, and up to 0.6 with two.
- **ELK never answers when its worker can't start or is stopped.** `place()` in `layout.ts` turns that into an error
  that the page shows, and gives up after 30 seconds. `place(graph, { seconds: 120 })` waits longer.
- The boxes can't be dragged, because the lines keep the corners that ELK gave them.
- A group needs `zIndex: -1`. Otherwise it hides the lines inside it.

## The code

CodeMirror draws only what is in the window, so 10,000 lines open at once. **Find**, or Ctrl-F after a click into the code, also
finds what is not drawn. The browser's own search can't. 

**The name of the file decides its colors:** `tool.py` is Python, and `CMakeLists.txt` is CMake. The package
`@codemirror/language-data` knows more than 100 languages and loads only the one that the page shows. A file that it
doesn't know is shown without colors. The tests check 16: C, C++, Python, JSON and twelve more.

**Keep `line-diff.ts` with the comparison.** CodeMirror's own way gives up early in a long file: with 7 changed lines in
10,000 it marked 8,572. This one compares whole lines first and marked exactly the 7. Files of 10,000 lines that differ almost
everywhere are compared for about 2 seconds. Then the page says that more is marked than has changed.

The page also says when two files differ in their kind of line break, or in the one at their end.

## The note

The page keeps nothing itself. `onSave` gets the whole note as Markdown.

- **A note that would lose something is not opened.** The editor has no place for pictures, footnotes and HTML, and would
  turn a tab in the code of a list into spaces. The page names what it found and shows the text as it is. It also compares
  the note before and after, and refuses one that would look different, with the part that it can't keep. To let people edit
  such a note too, show its Markdown in a plain `<textarea>`.
- **Save reads its own text again** before it hands it over. If a part would come back as something else, the page names
  it and does not save. Empty paragraphs, list items and quotes are left out, because Markdown has no form
  for them, and two line breaks after each other become a new paragraph.
- The page asks before someone leaves a note with unsaved text. In your app, `onUnsaved` tells you when to ask. `App.tsx`
  shows how.
- The Markdown keeps its meaning, but not each sign: `* a` becomes `- a`, a wrapped list item loses the indent of its
  further lines, and a table gets spaces around its cells.
- Names and code such as `cargo_copy` and `buf[i]` stay as they are, so that a text search still finds them. Tiptap alone
  would write `cargo\_copy`. Text that Markdown would read as something else still gets a sign in front or another form:
  `__init__` becomes `\_\_init\_\_`, and `vector<int>` becomes `vector&lt;int&gt;`. As code, in backticks, both stay whole.
- Markdown has no table without a head, so the first row of a pasted table becomes one. A table with
  merged cells can't be saved.
- Enter in a table cell makes a new line in the same cell, and pasted lines stay in the cell. A cell takes no list and no
  heading.
- A bold word directly beside other letters can have no form in Markdown, such as **Note:** followed by `text` without a
  space. Save then names the place.
- Opening a note of 250 KB took about 6 seconds, and one of 60 KB less than 1. The page stands still for that time.
- A source mark such as `[E1]` goes as a whole or not at all, also one that is typed or pasted. Its form is in
  `Source` in `note-format.ts`. Nothing checks that the source exists.
- A pasted picture is left out, and its address too. If you add Tiptap's picture extension, which is not in the image, a
  pasted picture from outside stays in the note as an address, and every reader's browser asks that address on a site
  without a policy.

## A strict policy

A Content Security Policy tells the browser what a page may load. `server.mjs` sends one that allows nothing from other
addresses and no styles from inside the page. CodeMirror and Tiptap add their styles that way, so they need a nonce, a
value that is new in each answer:

1. `html: { cspNonce: "__NONCE__" }` in `vite.config.mts` puts a mark into the built `index.html`.
2. The server replaces the mark with a new random value in each answer, and names the same value in the policy. It sends
   the policy with every file, because a worker follows the one that came with its own file.
3. `nonce.ts` reads it, and `code.ts` and `NoteEditor.tsx` hand it on.

`zod` tries `eval` once, and Firefox logs that the policy refused it. `z.config({ jitless: true })` before its first use stops that.

Without a policy nothing changes, and the nonce is ignored.

**If your server only hands out files**, it can't make a new value. Then:

- CodeMirror: draw it inside a shadow root, `parent: box.attachShadow({ mode: "open" })`, with the same value as `root`.
  Your own style sheet doesn't reach in there, so give colors such as that of `.marked` with `EditorView.theme({ ... })`.
- Tiptap: set `injectCSS: false` in place of `injectNonce`, and put the styles into your style sheet. They are the text in
  `node_modules/@tiptap/core/src/style.ts`.

Both worked under `style-src 'self'` in Chromium and Firefox when tried by hand. The sample does not use them and has no
test for them.

## Licenses

These came with the three parts. All but one have the MIT license, which asks you to keep its text with copies.

| License | Packages |
|---|---|
| EPL-2.0 or GPL-3.0-or-later, as you choose | `elkjs` |
| MIT, CodeMirror | `@codemirror/lang-cpp`, `@codemirror/language`, `@codemirror/merge`, `@codemirror/search`, `@codemirror/state`, `@codemirror/streamparser`, `@codemirror/view`, `@lezer/common`, `@lezer/cpp`, `@lezer/highlight`, `@lezer/lr`, `@marijn/find-cluster-break`, `crelt`, `style-mod`, `w3c-keyname` |
| MIT, Tiptap | `@tiptap/core`, `@tiptap/extension-blockquote`, `@tiptap/extension-bold`, `@tiptap/extension-bubble-menu`, `@tiptap/extension-bullet-list`, `@tiptap/extension-code`, `@tiptap/extension-code-block`, `@tiptap/extension-document`, `@tiptap/extension-dropcursor`, `@tiptap/extension-floating-menu`, `@tiptap/extension-gapcursor`, `@tiptap/extension-hard-break`, `@tiptap/extension-heading`, `@tiptap/extension-horizontal-rule`, `@tiptap/extension-italic`, `@tiptap/extension-link`, `@tiptap/extension-list`, `@tiptap/extension-list-item`, `@tiptap/extension-list-keymap`, `@tiptap/extension-ordered-list`, `@tiptap/extension-paragraph`, `@tiptap/extension-strike`, `@tiptap/extension-table`, `@tiptap/extension-text`, `@tiptap/extension-underline`, `@tiptap/extensions`, `@tiptap/markdown`, `@tiptap/pm`, `@tiptap/react`, `@tiptap/starter-kit` |
| MIT, what Tiptap brings | `fast-equals`, `linkifyjs`, `marked`, `orderedmap`, `prosemirror-changeset`, `prosemirror-commands`, `prosemirror-dropcursor`, `prosemirror-gapcursor`, `prosemirror-history`, `prosemirror-inputrules`, `prosemirror-keymap`, `prosemirror-model`, `prosemirror-schema-list`, `prosemirror-state`, `prosemirror-tables`, `prosemirror-transform`, `prosemirror-view`, `rope-sequence` |

**The build does what they ask.** `build.license` in `vite.config.mts` writes `dist/licenses.txt` with the license of every
package in the finished site, and the pages link to it. **ELK asks for more**, because a site passes it on when it sends
the file `elk-worker...js` to a browser. Under the EPL you say that its source code is available under that license, and
where. The graph page has that line. Keep it, and `build.license`, when you copy the graph into your app. If you change
ELK itself, you have to offer your changed source too. This is a summary and no legal advice.

## Limits

- Not tested: other browsers, screen readers, and use with the keyboard alone.
- Two people who edit the same note overwrite each other. The sample has no sign-in, and its server forgets the note when
  it stops.
- The layout of the same graph can differ after an update of ELK.
