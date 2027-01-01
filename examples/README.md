# examples

Small samples to try an image on, or to copy into your own project. The pages
in the last column use them. What only the tests use is in
[tests/fixtures](../tests/README.md).

| Folder | What it is | Used in |
|---|---|---|
| `native-ci/` | A small C and C++ project with CMake presets | [native-rocky8](../docs/images/native-rocky8.md), [search](../docs/images/search.md) |
| `native-project-image/` | A template: your own packages on top of `native-rocky8` | [Build a project its own way](../docs/tasks/native-build.md) |
| `sample-multimodule-project/` | A larger C and C++ project, built in the old way and in the new one | [Its own page](sample-multimodule-project/README.md) |
| `qa/` | Targets with planted bugs and campaigns to copy | [qa-native](../docs/images/qa-native.md), [qa-protocol](../docs/images/qa-protocol.md) |
| `ghidra-reader/` | Two small C programs | [Ghidra reader](../docs/tasks/ghidra-reader.md), [large global variables](../docs/tasks/ghidra-globals.md) |
| `frontend-build/` | A small React app | [frontend-node-toolchain](../docs/images/frontend-node-toolchain.md) |
| `react-app/` | A React app to start yours from, with TypeScript, Tailwind, a form, a table, a chart, a graph, tests and lint rules. The check of the frontend images builds it | [Make a web app](../docs/tasks/frontend-develop.md#i-start-a-new-one) |
| `evidence-app/` | Three pages for a site about code: a graph laid out by ELK, C code and two versions of it in CodeMirror, and a note in Tiptap that stays Markdown. The check of the frontend images builds it | [Evidence pages](../docs/tasks/frontend-evidence-pages.md) |
| `results-site/` | A web site that shows what SPT found in one program: the bugs, why they matter, the code, the search | [Its own page](results-site/README.md) |
| `browser-tests/` | A page, a test for it and the Playwright settings | [frontend-browser](../docs/images/frontend-browser.md) |
| `frontend-browser-smoke/` | A page that can show old data, and the check that notices | [Detect old data](../docs/tasks/frontend-browser-smoke.md) |
| `component-setup/` | How to read the ID of a saved image: the sample task of the `spt` launcher | [Component setup](../docs/tasks/component-setup.md) |
| `validate-job-report/` | One valid and one invalid report. The file jobs carry them as their sample | [Reporting component](../docs/tasks/reporting-component.md) |
| `spt.toml` | Every setting with its default. `scripts/spt settings FOLDER` copies it into your project | [Settings](../docs/tasks/settings.md) |
| `evidence_export.py` | Writes a small export that other tools can read | [Evidence export](../docs/contributing/evidence-export.md) |
