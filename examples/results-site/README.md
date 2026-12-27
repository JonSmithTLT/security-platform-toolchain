# A sample site for what SPT found

**Bottom line:** a small web site that shows the results of SPT for one program: each bug, why it matters, the input that
shows it, the C code around it, and what the search links to it. Look at it to see what SPT delivers in the end, or copy
from it for a site of your own. It is a sample and a test, not a part of SPT.

## See it

One command builds a program with five planted bugs, takes it through SPT, checks the site and leaves it running. You
need Linux x86-64, Docker, `binutils`, Python 3.12 with the [packages of the checks](../../.github/ci/requirements.txt),
and six images: `native-rocky8`, `qa-native`, `ghidra-reader`, `search`, `frontend-node-toolchain` and
`frontend-browser`. Start in the repository folder, as a normal user who may use Docker. It takes about two minutes.

```bash
spt=registry.internal/security-platform/spt
python3.12 -B tests/containers/qualify_results_site.py --keep --pictures ~/spt-try/results-site \
  --native-image "$spt-native-rocky8:latest" --qa-image "$spt-qa-native:latest" \
  --reader-image "$spt-ghidra-reader:latest" --search-image "$spt-search:latest" \
  --node-image "$spt-frontend-node-toolchain:latest" --browser-image "$spt-frontend-browser:latest"
```

```text
...
The site is at http://127.0.0.1:18831. To end it:
...
ALL SITE CHECKS PASSED
```

Open that address. The lines after it end the site and its servers and remove their folder. The pictures of the page
stay in `~/spt-try/results-site`.

## Where each part comes from

| On the page | What the site reads | Guide |
|---|---|---|
| The bugs, how bad and how easy they are, and their history | The bug store, a SQLite file | [Finding store](../../docs/tasks/finding-store.md) |
| What is new | Only the changes since the last look, copied into the site's own database | [Finding store](../../docs/tasks/finding-store.md) |
| The input, what ran with it and its report | The output folder of a replay | [Native fuzzing](../../docs/tasks/qa-rocky8.md) |
| The C code, its callers and how far to trust it | `export.sqlite` of a Ghidra export | [An export in SQLite](../../docs/tasks/ghidra-sqlite.md) |
| Links to source and documents, and the search box | `/v1/search` of the search server | [Search programs](../../docs/tasks/program-search.md) |

`server.mjs` asks SPT and serves the page. It uses only what comes with Node, so the frontend image runs it without a
network for npm. The browser never gets the token of the search server. If a part of SPT does not answer, the page says
so in that part and shows the rest.

## What a site has to do itself

- **Bugs have no HTTP address.** A site runs the commands of the [finding store](../../docs/tasks/finding-store.md) or
  opens its file. This one opens the file, without changing it, because the image that it runs in has no SPT commands.
- **A bug's record doesn't name its input.** The command line of `finding_report.py` has no option for the input or the
  replay command. This site finds them in the replay folder, by the crash key.
- **The tables of both SQLite files can change in any version of SPT**, as
  [what stays the same](../../docs/tasks/answers.md#what-stays-the-same) says. So this site refuses a version that it
  doesn't know, and needs a change then. For a site that has to last, read the bugs with the commands `list`, `get` and
  `history`: their answers keep their form.

## Limits

It shows one program, one replay folder and one bug store. It has no sign-in, so it listens only on
`127.0.0.1`. Set `HOST` only behind something that has one. It was tested
with Chromium only.
