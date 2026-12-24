# Find the guide for what you have

**Bottom line:** find what you received or have in the first column, and open its
guide. To run one of the images, start with
[its page](../images/README.md) instead.

For a component delivery on Linux x86-64, [verify the launcher and
catalog](component-setup.md#first-visit) against the sender's
independent digests before running anything. Save the verified launcher
outside the delivery. For a combined image archive, use the original
bundle loader.

| What you have | Where to start | First useful check |
|---|---|---|
| Offline text, reports, local source or QA cases | [Choose file jobs](file-jobs.md) | Convert reports, export and search text, compare paths or verify file contents without loading an image. |
| A complete job, local package list or file transfer | [Check a job](file-validation.md), [look up name candidates](file-candidates.md) or [verify an inventory](file-inventory.md) | Verify a producer receipt, select a dated data snapshot or compare file paths, lengths and hashes offline. |
| The opt-in research kit and a trusted receipt | [Check the starter and select tasks](research-delivery.md) | Verify the installed files, check a Git line or reopen a saved citation without the drive. Senders can [preview the selection](delivery-plan.md) and [leave the reader image behind](research-delivery.md#transfer-only-the-file-jobs). |
| `spt`, `catalog.json` and `parts/` | [Choose a task](receiver-tasks.md) with `spt init` | Review required parts, sizes and paths. After approval, run the first check in the installed guide. |
| A previous installation | [Run `spt tasks` without the transfer drive](receiver-tasks.md#come-back-without-the-transfer-drive) | Verify installed files and find the next check. [Compare a new delivery](receiver-tasks.md#compare-a-later-delivery) to see missing parts and reusable prerequisites before updating. |
| A testing pack with `spt-pack.sh` | [Check and load it](testing-pack.md) | Try a small job in every image without a network. The build, fuzzing and Ghidra images are in it. |
| A `make bundle` archive | [Load and verify the bundle](../contributing/make-targets.md#load-and-verify-an-offline-bundle) | Check image startup. With matching source and staged data, run the [functional checks](../contributing/make-targets.md#run-functional-smoke-tests). |
| A [build image](native-ci.md), loaded or saved as `native.tar` | [List its packages](package-list.md) and keep a list of the static libraries you link | [Check it for fixes offline](vulnerability-check.md) every month, with the Grype database carried as a separate file. [Rebuild it from a local mirror](offline-image-maintenance.md). |
| A Python build or library pack | [Build the search image offline](offline-search-image.md) or [install one environment](wheel-components.md) | Run the file jobs in the image, or identify known text or rank and tokenize passages. Add only the next domain you need. |
| A reporting wheel component | [Install six wheels](reporting-component.md) | Validate two sample reports offline, including a well-formed report of a failed job. |
| A frontend build component | [Build now and add Chromium later](frontend-components.md) | Pass two tests, then [check the saved UI](receiver-tasks.md#use-the-selected-frontend) after a browser-only update. |
| A Git repository at a known commit | [Search exact lines](source-search.md) or [give agents an always-running search server](mcp-servers.md), or [one pinned session](source-agent.md) | For C code, [trace a field or function](source-trace.md) to its uses, conditions and callers, without a build. For other languages and for impact, SPT has [no call graph](../../KNOWN_LIMITATIONS.md#no-call-graph): search names with `search_source`, follow a function with `git log -L`, and compare two commits with the `diff` command of the [`source-diff`](file-diff.md) file job. Keep the Git citations. |
| A reader component | [Load the reader](reader-component.md) | Check the sample, [open a saved revision](ghidra-server.md), [compare two programs](ghidra-data.md) or [resume a listing](ghidra-recovery.md). |
| A Ghidra program that you want to search | [Export it in full](ghidra-verbose-export.md) into the folder of the [always-running search](program-search.md) | Agents and dashboards then find its functions, strings, constants and types by keyword, together with your source and documents and the links between them, without Ghidra. |
| A saved Ghidra function export and its independent controls | [Install the client and six wheels](saved-job-components.md) and [import the program](program-import.md) | Reopen a citation locally. With an approved model, [resume a job](program-job.md) and [measure retrieval](program-relevance.md) before publishing. |
| An existing [verified export and keyword index](ghidra-export.md) | [Run a scheduled delivery offline](saved-program-jobs.md) | Replay the job without re-encoding unchanged inputs. |

Use [`spt tasks DELIVERY --sha256 HASH`](receiver-tasks.md#compare-a-later-delivery)
with the trusted catalog digest to check the incoming layout and see
component sizes. Preview a selection to verify its contents. Run the
workload to check the result. An older launcher can still verify files
with `status` and accept IDs for `update`.
You can [update only the saved-jobs client](saved-job-components.md#update-just-the-client)
and reuse the verified wheels. Component transfers are separate from
`make bundle`.
