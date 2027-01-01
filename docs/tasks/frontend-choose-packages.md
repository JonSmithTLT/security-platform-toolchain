# Which package of the frontend image to use for what

**Bottom line:** find your job in the first table and take the package it names. All of them install without internet
from the [frontend image](../images/frontend.md), in the versions below.

The names and versions are those of [`package.json`](../../requirements/frontend/package.json) and its lockfile, and
[a check](../contributing/documentation.md#when-a-package-changes) compares them. An app that still has the
[lockfile of SPT 1.0](../../MIGRATING-2.0.md#frontend-packages) gets the older versions.

**Examples on the web are often for older versions.** The names in `@tanstack/react-table`, `@xyflow/react` and
`react-resizable-panels` have changed. Copy from the examples linked here, and see
[what changed since 1.0](../../MIGRATING-2.0.md#frontend-packages).

## Find it by job

| You want | Take |
|---|---|
| Data from an API on the page, with loading, errors and refresh | `@tanstack/react-query` |
| Typed calls to an API that has an OpenAPI file | `openapi-typescript` and `openapi-fetch` |
| To check data that comes from outside | `zod` |
| A form | `react-hook-form`, with `zod` through `@hookform/resolvers` |
| A value that many parts of the page share | `zustand`, or a React context if it rarely changes |
| A table that sorts, filters or has pages | `@tanstack/react-table` |
| A list or table with thousands of rows | `@tanstack/react-virtual`, with `@tanstack/react-table` if it also sorts |
| Bars, lines or areas of numbers | `recharts` |
| Boxes and arrows, such as a call graph | `@xyflow/react`, with `elkjs` to place the boxes and lines, or `dagre` for a few boxes |
| Text in Markdown, such as a report | `react-markdown` with `remark-gfm` |
| JSON to look through | `react-json-view-lite` |
| Source code to read and search, with a line marked | [CodeMirror](#code-and-notes) |
| Its colors, in the language that the file's name says | `@codemirror/language-data` |
| Two versions of a file side by side | `@codemirror/merge` |
| A few lines of code in color | `prismjs` |
| Text that a person edits and that stays Markdown | [Tiptap](#code-and-notes) |
| CSV or YAML, in or out | `papaparse`, `yaml` |
| A dialog, menu, tab or tooltip | The [Radix package](#dialogs-menus-and-controls) of that name |
| Ctrl-K to find a command or a page | `cmdk`, and a key handler of your own that opens it |
| Several pages, each with its own address | `react-router-dom` |
| One broken part that must not take down the page | `react-error-boundary` |
| "2 hours ago" | `date-fns` |
| A day to pick from a calendar | `react-day-picker` |
| Icons | `lucide-react` |
| Colors, sizes and spacing | `tailwindcss` |
| To save what the page made as a file | `file-saver` |
| A short message, such as "Saved" | `sonner` |
| Panes that the user can resize | `react-resizable-panels` |
| Unit tests, and tests in a real browser | `vitest` with `@testing-library/react`, and `@playwright/test` |
| An API that is not there yet, or not in tests | `msw` |
| Screenshots from a script | `playwright` |

## Where two fit

| Choice | Take the first when | Take the second when |
|---|---|---|
| `@tanstack/react-query` or `zustand` | The server owns the data, such as a list of findings | Only the page knows it, such as an open sidebar or the chosen theme |
| `zustand` or `react-hook-form` | Several parts of the page use the value | It is what someone types before pressing Save |
| `openapi-fetch` or the browser's fetch with `zod` | The API has an OpenAPI file. TypeScript finds a wrong path or field, but nothing checks the answer at run time | The API has none, or you don't trust its answers |
| `sonner` or `@radix-ui/react-toast` | Nearly always: one `<Toaster />`, then `toast("Saved")` from anywhere | You need to build each part of the message yourself |
| `@radix-ui/react-dialog` or `@radix-ui/react-alert-dialog` | The user fills in or reads something | The user must answer first, such as "Delete this?". A click outside does not close it |
| `@radix-ui/react-popover` or `@radix-ui/react-tooltip` | It has something to click | It is a few words about a button |
| `@radix-ui/react-select` or `cmdk` | The list is short | The user should type to find an entry. Put it inside `@radix-ui/react-popover` |
| `@radix-ui/react-select` or `@radix-ui/react-dropdown-menu` | The user chooses a value, such as a severity | The user starts an action, such as "Copy" or "Delete" |
| `clsx` or `tailwind-merge` | A class depends on a condition | A component takes classes from outside, and those must win over its own |
| `clsx` or `class-variance-authority` | There are one or two conditions | A component has named looks, such as a small, a large and a red button |
| `msw` or `page.route` of `@playwright/test` | Unit tests, or the live page while you work, need the API | Only browser tests need it, as in [the sample](../../examples/react-app/e2e/app.spec.ts) |
| `prismjs` or `react-json-view-lite` | It is code, or a short piece of JSON | It is JSON with parts to open and close |
| `elkjs` or `dagre` | Lines must not run through other boxes, boxes have groups, or a line ends at a field | The graph is small and simple. It loads a sixth of the code, and needs no worker |
| CodeMirror or `prismjs` | The code is long, or the reader searches in it, or a line has to be marked | It is a short piece in a text |
| Tiptap or `react-markdown` | A person changes the text | It is only shown |
| `recharts` or `@xyflow/react` | You show amounts | You show what is connected to what |
| `@tailwindcss/vite` or `@tailwindcss/postcss` | The app is built with Vite, as here | Another tool builds it, through PostCSS |
| `vitest` or `@playwright/test` | You test a function or one component, in milliseconds | You test the built app as a user sees it, in Chromium and Firefox |

## The base of an app

| Package | Version | Use it for | Good to know |
|---|---|---|---|
| `react` | 19.3.1 | Every page and component | |
| `react-dom` | 19.3.1 | Putting React on the page, once in `main.tsx` | |
| `react-router-dom` | 7.18.8 | More than one page, with addresses that can be shared, such as `/findings/12` | The server must answer `index.html` for addresses that it does not know. Otherwise a reload or a shared link gives 404. For one page with tabs, take `@radix-ui/react-tabs` |
| `react-error-boundary` | 6.1.7 | Keeping the rest of the page when one part crashes, such as a chart with odd data | It catches errors while React draws, not those in a click handler |
| `zustand` | 5.1.0 | Values that many parts share, such as the filters of a dashboard | Not for data of the server: `@tanstack/react-query` keeps that fresh |
| `nanoid` | 5.1.16 | Short random IDs, such as for a new row before it is saved | The browser's own `crypto.randomUUID()` works only on HTTPS and localhost |
| `react-day-picker` | 10.0.3 | A calendar to pick a day from, also with the keyboard alone | [Example](../../examples/react-app/src/DateField.tsx), in a `@radix-ui/react-popover`. Keep a day as `2027-01-31`. `toISOString()` can turn it into the day before |
| `date-fns` | 4.4.0 | "2 hours ago", or the days between two dates | To show one date, the browser's `Intl.DateTimeFormat` is enough |

## Data, forms and files

| Package | Version | Use it for | Good to know |
|---|---|---|---|
| `@tanstack/react-query` | 5.108.9 | Loading data from an API, keeping it, and loading it again after a change | [Example](../../examples/react-app/src/parts.ts) |
| `openapi-typescript` | 7.13.0 | Making types from an OpenAPI file: `npx openapi-typescript openapi.json -o src/api.d.ts` | Run it again when the API changes. FastAPI, for example, serves such a file |
| `openapi-fetch` | 0.17.0 | Calling that API with those types | Needs the file of `openapi-typescript` |
| `zod` | 4.6.7 | Checking the shape of data at run time, and getting its type from the same lines | [Example](../../examples/react-app/src/parts.ts) |
| `react-hook-form` | 7.94.0 | Forms with checks and error messages, such as settings or "Add part" | [Example](../../examples/react-app/src/App.tsx). One search box needs only `useState` |
| `@hookform/resolvers` | 7.0.24 | Letting a `zod` schema check the form | Import `@hookform/resolvers/zod` |
| `papaparse` | 5.7.2 | Reading a CSV file that the user picks, or making one from a table | For a file that opens in a spreadsheet, set `escapeFormulae: true`, so that a cell can't run as a formula |
| `yaml` | 2.9.1 | Reading and changing YAML, such as a settings file | `parseDocument` keeps the comments |
| `file-saver` | 2.0.5 | Saving what the page made, such as a CSV file | For a file on the server, a link with `download` is enough |

## Tables, charts, graphs and documents

| Package | Version | Use it for | Good to know |
|---|---|---|---|
| `@tanstack/react-table` | 9.3.3 | Sorting, filtering, grouping and paging rows, such as a list of findings | [Example](../../examples/react-app/src/Overview.tsx). It has no look of its own: you write the `<table>`. A few fixed rows need only that. [Keep the rows in `useMemo`](#rows-for-the-table-package) if you filter them yourself |
| `@tanstack/react-virtual` | 3.15.4 | Drawing only the rows in view, such as a log with 50,000 lines | The browser's own search on the page finds only rows that are drawn |
| `recharts` | 3.11.3 | Bar, line, area and pie charts, such as crashes for each day | [Example](../../examples/react-app/src/Overview.tsx). Each point is an SVG element, so thin out very long series first |
| `@xyflow/react` | 13.1.0 | A graph to move and click, such as who calls which function | [Example](../../examples/react-app/src/Overview.tsx). It does not place the boxes |
| `dagre` | 0.8.5 | Placing the boxes of a graph in layers, from top to bottom or left to right | [Example](../../examples/react-app/src/Overview.tsx). It only gives positions and draws nothing |
| `elkjs` | 0.12.2 | Placing boxes in groups, and lines that go around the other boxes and can end at a field | [Example](../../examples/evidence-app/src/layout.ts). Run it in a worker, or the page stands still. [Its license](frontend-evidence-pages.md#licenses) asks for something when you pass it on |
| `react-markdown` | 10.1.0 | Showing Markdown, such as notes or an agent's report | It does not draw HTML in the text. It does load a picture from any address in it. For text from others, [leave pictures out](#markdown-from-others) |
| `remark-gfm` | 4.0.1 | Tables, task lists and bare links in that Markdown | Without it, a table stays plain text |
| `rehype-sanitize` | 6.0.0 | Removing unsafe HTML when another plugin lets HTML in | Not needed for `react-markdown` alone. It doesn't stop pictures. The usual plugin that lets HTML in, `rehype-raw`, is not in the image |
| `react-json-view-lite` | 2.5.0 | JSON as a tree to open and close, such as an answer of an SPT server | Import `react-json-view-lite/dist/index.css` too |
| `prismjs` | 1.30.0 | Coloring source code | Import each language, such as `prismjs/components/prism-c`. Some need another one first: C++ needs C before it. It is no editor |

### Rows for the table package

`@tanstack/react-table` takes a new list for new data. A list that you filter while the component draws is new each time. A table
with pages then jumps back to page 1 as soon as somebody turns the page. With version 8, which the images of 1.0 have, the
page hangs as soon as it opens, also without pages. The same goes for `map`, a sorted copy and `data ?? []`. A build doesn't
show it, so test it in a browser. Keep the list in `useMemo`:

```tsx
const shown = useMemo(() => runs.filter((run) => run.job.includes(text)), [runs, text]);
const table = useTable({ features, columns, data: shown });
```

### Markdown from others

`react-markdown` draws no HTML and removes links that run code. It does draw pictures, and the browser fetches each from the
address in the text. So a note or a model's answer can tell a stranger that somebody reads it, and send data along in the address.
Leave pictures out:

```tsx
<Markdown remarkPlugins={[remarkGfm]} disallowedElements={["img"]}>{note}</Markdown>
```

## Code and notes

[Evidence pages](frontend-evidence-pages.md) shows how the parts go together, and what each leaves out.

| Package | Version | Use it for | Good to know |
|---|---|---|---|
| `@codemirror/view` | 6.44.5 | Showing code or text, also 10,000 lines | [Example](../../examples/evidence-app/src/CodeView.tsx). Under a strict policy it needs [a nonce](frontend-evidence-pages.md#a-strict-policy) |
| `@codemirror/state` | 6.7.6 | The text and the settings of such a view | |
| `@codemirror/language` | 6.13.1 | Colors and folding | |
| `@codemirror/lang-cpp` | 6.0.3 | C and C++ | Only if the page shows nothing else. For other languages, take `@codemirror/language-data` |
| `@codemirror/language-data` | 6.5.2 | The colors of more than 100 languages, by the name of the file | [Example](../../examples/evidence-app/src/code.ts). The browser loads only the language that it shows. The build makes a small file for each language, so `dist/` has more than 100 |
| `@lezer/highlight` | 1.2.5 | The names of what gets a color, such as a comment | |
| `@codemirror/search` | 6.7.3 | Ctrl-F, also for lines that are not drawn | |
| `@codemirror/merge` | 6.13.0 | Two versions side by side | [Example](../../examples/evidence-app/src/CompareView.tsx). Take its [`line-diff.ts`](../../examples/evidence-app/src/line-diff.ts) too: without it, a long file is marked almost whole |
| `@tiptap/react` | 3.35.3 | An editor for text with headings, lists and tables | [Example](../../examples/evidence-app/src/NoteEditor.tsx). All `@tiptap` packages need the same version |
| `@tiptap/starter-kit` | 3.35.3 | Its usual parts, such as bold, lists and links | Switch off `underline`, or `i++ and j++` is underlined |
| `@tiptap/extension-table` | 3.35.3 | Tables in it | |
| `@tiptap/extension-list` | 3.35.3 | Task boxes in it | |
| `@tiptap/markdown` | 3.35.3 | Reading and writing Markdown | It loses pictures, footnotes and HTML without a word. [The example](../../examples/evidence-app/src/note-format.ts) refuses such a text |
| `@tiptap/pm` | 3.35.3 | The parts that Tiptap is built on | The others need it. You rarely import it |

## Dialogs, menus and controls

The Radix packages handle the keyboard, the focus and screen readers, and have no look of their own. Style them with
Tailwind. The [sample app](../../examples/react-app/src/App.tsx) has a dialog.

| Package | Version | Use it for | Good to know |
|---|---|---|---|
| `@radix-ui/react-dialog` | 1.3.6 | A window over the page, such as "New part", or a panel from the side | |
| `@radix-ui/react-alert-dialog` | 1.2.6 | "Delete this?" | |
| `@radix-ui/react-popover` | 1.4.1 | A small box beside a button, such as filters | |
| `@radix-ui/react-tooltip` | 1.5.1 | A few words when the pointer or focus is on something | It does not open on touch screens, so never put anything needed only there |
| `@radix-ui/react-dropdown-menu` | 2.3.1 | Actions behind a button, such as "..." in a row | To choose a value, take `@radix-ui/react-select` |
| `@radix-ui/react-context-menu` | 2.5.1 | Actions on a right click, such as on a node of a graph | Offer the same actions elsewhere too, because nobody sees that it is there |
| `@radix-ui/react-select` | 2.5.1 | Choosing one value of a short list | The browser's `<select>` is simpler if its look is fine |
| `@radix-ui/react-tabs` | 1.2.6 | Several views in one place | |
| `@radix-ui/react-checkbox` | 1.4.6 | Yes or no in a form, or choosing rows | |
| `@radix-ui/react-switch` | 1.4.6 | On or off at once, without Save | In a form with Save, take the checkbox |
| `@radix-ui/react-label` | 2.1.21 | The text of a control | |
| `@radix-ui/react-progress` | 1.2.5 | How far a job is | |
| `@radix-ui/react-scroll-area` | 1.4.5 | A scroll bar with your own look | For plain scrolling, `overflow-auto` of Tailwind is enough |
| `@radix-ui/react-separator` | 1.2.4 | A line between two parts | |
| `@radix-ui/react-slot` | 1.5.4 | Giving your button's look to another element, such as a link | For writing your own components |
| `@radix-ui/react-toast` | 1.3.6 | Short messages that you build yourself | `sonner` is less work |
| `cmdk` | 1.1.1 | A list that filters as you type, such as a command menu | |
| `sonner` | 2.0.8 | "Saved", or "Export failed" with a button | |
| `react-resizable-panels` | 4.27.6 | Panes with a border to drag, such as a list beside its details | The parts are `Group`, `Panel` and `Separator`. Older examples say `PanelGroup` and `PanelResizeHandle` |

## Look

| Package | Version | Use it for | Good to know |
|---|---|---|---|
| `tailwindcss` | 4.3.5 | Styling with classes in the component, such as `p-4` | [Example](../../examples/react-app/src/app.css). Colors and sizes of your own go in `@theme` |
| `@tailwindcss/vite` | 4.3.5 | Tailwind in an app that Vite builds | [Example](../../examples/react-app/vite.config.mts) |
| `@tailwindcss/postcss` | 4.3.5 | Tailwind in a build that uses PostCSS | Not together with `@tailwindcss/vite` |
| `postcss` | 8.5.35 | Other PostCSS plugins | Tailwind with Vite needs no setup of it |
| `autoprefixer` | 10.7.1 | Prefixes for old browsers in CSS without Tailwind | Tailwind 4 adds them itself |
| `tailwindcss-animate` | 1.0.7 | Fading and sliding when a dialog opens, with `animate-in` | Load it with `@plugin "tailwindcss-animate";` |
| `clsx` | 2.1.1 | Classes that depend on a condition | |
| `tailwind-merge` | 3.7.3 | Letting the last of two classes win, such as `p-2` and then `p-4` | For components that take a `className`, often around `clsx` |
| `class-variance-authority` | 0.7.1 | The variants of one component, such as a small and a large button | |
| `lucide-react` | 1.94.0 | Icons | Import each icon by name, so that the build holds only those |

## Build, types and tests

| Package | Version | Use it for | Good to know |
|---|---|---|---|
| `vite` | 8.4.4 | The live page while you work, and the finished `dist/` | [How to use it every day](frontend-develop.md) |
| `@vitejs/plugin-react` | 6.3.1 | React in Vite | |
| `vite-tsconfig-paths` | 6.1.1 | Short imports such as `@/parts` from the `paths` of `tsconfig.json` | Vite 8 can do it alone, with `resolve: { tsconfigPaths: true }` |
| `typescript` | 5.9.3 | Finding wrong types, with `npm run typecheck` | Vite does not check types |
| `@types/react` | 19.3.4 | Types of `react` | |
| `@types/react-dom` | 19.3.0 | Types of `react-dom` | |
| `@types/node` | 26.6.12 | Types of Node, for scripts and configuration files | They are for a newer Node than the 22 of the image. So a type can be there and the function not, such as `URLPattern` |
| `@types/dagre` | 0.7.54 | Types of `dagre` | |
| `@types/file-saver` | 2.0.7 | Types of `file-saver` | |
| `@types/papaparse` | 5.5.3 | Types of `papaparse` | |
| `@types/prismjs` | 1.26.6 | Types of `prismjs` | |
| `vitest` | 5.1.2 | Unit tests | [Example](../../examples/react-app/src/app.test.tsx) |
| `jsdom` | 31.3.0 | A browser in name only, for unit tests of components | It has no layout, so sizes are 0. For how it looks, take `@playwright/test` |
| `@testing-library/react` | 16.3.3 | Drawing a component in a test, and finding things as a user does | |
| `@testing-library/user-event` | 14.6.15 | Typing and clicking in such a test | |
| `@testing-library/jest-dom` | 8.0.0 | Checks such as `toBeVisible()` | |
| `msw` | 3.0.12 | Playing the API in tests, or while the real one is missing | In a browser it needs HTTPS or localhost, and the file that `npx msw init public --no-save` makes |
| `@playwright/test` | 1.66.1 | Tests in Chromium and Firefox | [Example](../../examples/react-app/e2e/app.spec.ts). The browsers are [in the image](frontend-images.md) |
| `playwright` | 1.66.1 | Driving a browser from a script, such as for screenshots | For tests, take `@playwright/test` |
| `eslint` | 9.39.5 | Finding mistakes, with `npm run lint` | [Example](../../examples/react-app/eslint.config.mjs), with all the parts below |
| `@eslint/js` | 9.39.5 | ESLint's own rules | |
| `typescript-eslint` | 8.76.0 | Rules for TypeScript | |
| `eslint-plugin-react` | 7.37.5 | Rules for React | |
| `eslint-plugin-react-hooks` | 7.1.1 | Finding wrong use of hooks, such as a missing dependency | |
| `eslint-plugin-react-refresh` | 0.5.8 | Finding what keeps the live page from updating | |
| `eslint-plugin-jsx-a11y` | 6.10.2 | Finding controls that a keyboard or screen reader can't use | |
| `eslint-config-prettier` | 10.2.0 | Switching off the rules that Prettier takes care of | |
| `prettier` | 3.10.3 | One layout for all code: `npx prettier --write src` | |
| `pnpm` | 10.34.10 | Another package manager | The checks here use only npm |

## What it does not have

The image has no map, no translations and no ready-made look for the
controls. npm says `ENOTCACHED` for a package that is not there.
[Add it on a machine with internet](frontend-packages.md#updating-the-cache).
