# Find the guide for what you have

**Bottom line:** find what you received or have in the first column, and open its
guide. To run one of the images, start with
[its page](../images/README.md) instead.

| What you have | Where to start | What you can do then |
|---|---|---|
| An SPT pack with `spt-pack.sh` | [Run `bash spt-pack.sh init`](testing-pack.md#start-here) in its folder | Try a small job in every image without a network. |
| SPT set up, and a wish or a problem | [Type `spt`](menu.md) | Open the guide of a job, have a broken setup repaired, or replace Ghidra, with one key each. |
| A project, and a job to do in it | [Start it with `spt run`](runs.md) | Build and test, scan, fuzz or export with one short command, and do it again or compare two runs. `npm test`, or a script of your own, runs in an image too. |
| C or C++ code to build and test | [Run the native checks](native-ci.md) or [build your own project](native-build.md) | Get test results, warnings and package lists. [Fuzz it](qa-rocky8.md) after that. |
| An image that your project builds in today, or libraries and packages that the build needs | [Add them to an SPT image](project-image.md) | Build, test and fuzz with them, and make the image again from one file. |
| A crash from a fuzzing run | [Compare two crashes](crash-key.md) or [ask whether your program has the same one](reachability.md) | Decide whether two crashes are the same bug, and whether a stranger's input can reach it through your real program. |
| A crash of an older version of your program | [Find what fixed it](find-fix.md) | See which releases have the crash, and the commit and line that fixed it. |
| A [build image](native-ci.md), loaded or saved as `native.tar` | [List its packages](package-list.md) and keep a list of the static libraries you link | [Check it for fixes offline](vulnerability-check.md) every month, with the Grype database carried as a separate file. [Rebuild it from a local mirror](offline-image-maintenance.md). |
| A Git repository | [Give agents an always-running search server](mcp-servers.md), [search exact lines yourself](source-search.md), or use [one pinned session](source-agent.md) | For C code, [trace a field or function](source-trace.md) to its uses, conditions and callers, without a build. For any language, [find the commit that changed a line](source-history.md) and the releases that have it. For other languages and for impact, SPT has [no call graph](../../KNOWN_LIMITATIONS.md#no-call-graph): search names with `search_source`, follow a function with `git log -L`, and compare two commits with [`diff`](file-diff.md). |
| A program, or a Ghidra project | [Read it without a desktop](ghidra-local.md) or [from a Ghidra Server](ghidra-server.md) | [Export everything about it](ghidra-verbose-export.md) as text, or let [an agent research it](ghidra-research.md). |
| Claude Code or Codex, which asks you before each job | [Let it start jobs](agents-allowed.md) | One command writes that into its settings, and takes it back. SPT then looks at what the agent starts. |
| A registry of your own, where people look for images | [Give SPT's images its name too](image-names.md) | Find them under both names, push them, and pull them on another machine. |
| A Ghidra of your own, as a zip | [Put it into the image](ghidra-replace.md), without internet | Use the version that your Ghidra Server has. |
| An export of a program that you want to search | [Put it in the always-running search](program-search.md) | Agents and dashboards find its functions, strings, constants and types, together with your source and documents and the links between them, without Ghidra. |
| An export of a program that you want to query in SQL | [Keep it in one SQLite file](ghidra-sqlite.md) (experimental) | Attach it to a site's own database, or open it with any SQLite program. |
| A site or a script that reads what SPT answers | [Read the answers](answers.md) | Use one reader for all of them, and see what an answer lacks. A [sample site](../../examples/results-site/README.md) shows it at work. |
| A project that needs other limits, such as a week of fuzzing | [Keep its settings in one file](settings.md) | See and change every time limit and memory limit in one place. |
| A web app | [Check it, or start one](frontend-develop.md), [choose the packages for it](frontend-choose-packages.md), or [show a graph, C code and notes](frontend-evidence-pages.md) | [Test it in Chromium and Firefox](frontend-images.md) with one command, and see what is where in the images. |
| Reports, folders or files to check, and no Docker | [File jobs](file-jobs.md) | [Check a job report](file-validation.md), [convert scanner reports](file-conversion.md), [compare paths](file-diff.md) or [verify copied files](file-inventory.md). |
| `spt`, `catalog.json` and `parts/` | [Choose components](component-setup.md) | Review sizes and paths, install, and run the first check in the installed guide. |
| A connected machine, and an offline one that must build `spt-search` | [Build it without a network](offline-search-image.md) | Run the file jobs and the search servers there. |
