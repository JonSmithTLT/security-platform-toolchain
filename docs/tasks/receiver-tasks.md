# Choose an offline task and find the next check

Start in **one received component directory** on Linux x86-64. You need
Bash and Python 3.12. Use a normal user account. Keep your launcher,
component root and application data separate. No checkout, engine or
network is needed to choose files.

## First visit

Check the instructions in `START-HERE.md` against a trusted copy of the
[launcher](../../scripts/spt) or follow the [verification procedure](component-setup.md#first-visit).
The launcher and catalog digests do not cover the separate starter file.
Obtain both digests through a trusted channel. Save the verified launcher
outside the delivery and the component root. Keep its absolute path.
`init` shows the purpose, ID, version and size of each choice. Enter
the task number or ID. Separate multiple choices with spaces. Numbers
are specific to that menu. In scripts use `--select` with IDs only.

| What you have | Choose | First check after installation |
|---|---|---|
| A shared program and an authorized reader host | `ghidra-reader` | [Load explicitly and check the local example](reader-component.md#load-the-active-image). Compare the input digest before trying a server. |
| A saved export with independent reader controls | `saved-jobs` with the import tools | [Install the reporting environment](saved-job-components.md#install-and-check) and [reopen a citation](program-import.md). The reader can stay on another host. |
| A local Git project and a full commit ID | `source-search` | [Check two commits](source-component.md#check-two-commits), then search your project for a literal and reopen its cited line. |
| Job reports only | `reporting` | [Test two reports](reporting-component.md#test-two-reports). Check that the valid sample passes and the invalid one fails. |
| A frontend task | `frontend-build` | [Build from the existing selection](#use-the-selected-frontend). Save the compiled sites. |
| The saved frontend build and the optional browser | `frontend-browser` | [Check the saved output](#use-the-selected-frontend). Retain the matching build component. |

Only the received catalog determines which choices appear. Custom tasks
carry their own guides. Pick the task you want even when its prerequisites
also appear. **Include** means an additional component from this delivery.
**Reuse installed** means an existing prerequisite satisfies the version
pin. For example, choosing `saved-jobs` in a fresh two-component delivery
also brings `reporting`. Choosing just `reporting` leaves the client out.

Read the complete proposal. Check the changes, retained versions, paths
and staging space. Enter alone cancels. Type `apply` only to accept this
proposal. A file selection never loads images, creates a Python environment,
starts a service or tests a workload. Run the check in the installed guide.

## Come back without the transfer drive

Restore `launcher` to your verified copy. Use your previous `--root`
if it differs from the default. In a fresh Bash shell run the following.

```bash
set -euo pipefail
read -rp 'Absolute path to retained verified spt > ' launcher
root="$HOME/.spt"
spt=(python3.12 -I "$launcher")
"${spt[@]}" tasks --root "$root"
```

Read the printed guide in place. `tasks` verifies the active files and
suggests a first check. It never runs the example. The check can take
time for large installed archives. Preserve settings, environments,
receipts and results outside the installation.

## Use the selected frontend

Keep the same verified launcher, root and engine store. Use the command
below when you have already selected `frontend-build`. It verifies files
and prints a guide carried inside the launcher. No original media, new
setup directory or repeat of `init` is required.

```bash
"${spt[@]}" tasks --guide frontend --root "$root"
```

1. Run the first block in Bash on each visit. Enter the absolute launcher
   and installation paths and your engine. It looks up the selected
   build directory via `status`.
2. To create the first output, run the build block. Look for two passing
   checks. Save the printed directory with `initial.json`, `node-image.json`,
   `build-only.json` and `build/proof`.
3. After [adding the optional browser](#compare-a-later-delivery), repeat
   the first block. Skip the build. Run the Chromium block and enter the
   saved run directory. Check the matching build selection, unchanged
   receipt, three views and release citations.

Only the explicit build and browser blocks load and run images. The printed
guide is available with `--json` as `result.kind=guide` and `result.text`.
The [sender and fresh-install guide](frontend-components.md) can stay at
its original version inside each component.

## Compare a later delivery

In the same shell point the retained launcher at the new directory.
Get the new trusted catalog digest separately. You can bring just a
client update when its exact prerequisite is still installed.

```bash
read -rp 'New delivery directory > ' media
read -rp 'Trusted catalog SHA-256 > ' digest
incoming=("$media" --sha256 "$digest" --root "$root")
"${spt[@]}" tasks "${incoming[@]}"
```

Each numbered choice is evaluated on its own against the active selection.
For a [client-only update](saved-job-components.md#update-just-the-client)
expect the previous and incoming client versions
and `Reuse installed reporting v2`. With no prerequisite installed, expect
`DEPENDENCY`. Request the compatible delivery before continuing. An update
to a shared runtime can be blocked alone while the matching application
and runtime together form a valid selection.

If the client catalog omits a prerequisite, that reuse message checks
its revision. For exact file and metadata matching, ask for the approved
full catalog and [use `update-checked`](checked-update.md) instead of the
ordinary update below. You can still leave the wheels on the sender.

An older delivery may contain a CRLF copy of `LICENSE`. New Git exports
use LF. Even that difference changes the file hash and can trigger
`VERSION_CONFLICT` for the same component version. Leave the installed
files and catalogs untouched. For a reissue ask for the original verified
delivery. For a newer client with a compatible installed `reporting` v2,
verify the approved profile digest and request the client-only update.
Otherwise install a complete verified set in a fresh private `--root`.

When you want to review a change, run `"${spt[@]}" update "${incoming[@]}"`.
Select the task. Confirm that unrelated components stay in place. After
the change repeat the actual workload check. To review restoring the
preceding file selection, run `"${spt[@]}" rollback --root "$root"`. See
[recovery and approval](component-setup.md#add-replace-or-roll-back).
Changing a file selection does not restore an environment or database.

## Inspect a delivery from a script

Use `"${spt[@]}" tasks "${incoming[@]}" --json`. Check both the exit
status and [response envelope](component-setup.md#scripted-use). On success
`result.kind` is `tasks`. A successful scan can contain blocked choices.
Prompts require both input and output on a terminal. If either is
redirected, specify the trusted digest explicitly and use IDs for selection.

| Result field | Meaning |
|---|---|
| `root`, `revision`, `can_rollback` | The observed selection. The scan never changes it. |
| `active` | Verified installed descriptors with a `guide` path and a `next_step` suggestion. |
| `command` | `init` for an empty selection, `update` when components are active. Null without a delivery. |
| `available` | Offers by ID with `action` of `add`, `update`, `unchanged` or `blocked`. Each carries `active_version`, incoming `version`, `bytes` for that component and its direct `requires`. |
| `available.ID.include` and `available.ID.reuse` | Prerequisite IDs and versions from the delivery and the installation respectively, including indirect dependencies when resolved. |
| `available.ID.issue` | First blocking `code` and `message` for that choice, or null. An incomplete task can be skipped. |
| `checks` | `installed` is `verified` when present. `incoming` is `layout_only` for a delivery. Absent checks are null. `workloads` is always `not_checked`. |

The scan checks catalog identity and incoming part names, types and sizes.
A same-length substitution can still pass this check. Use a separate
[selection preview and approval](component-setup.md#scripted-use) to verify
the combined choices, free space and content hashes. The scan supplies no
approval digest. If an offered copy of an installed prerequisite is missing
parts, choosing that copy directly can be blocked while another task can
reuse the verified installation.

The catalog and selection formats are unchanged. Older trusted launchers
can continue using `status` and `init` or `update` by ID. To use `tasks`
with an older delivery, obtain a newer launcher and independently verify
its digest first. Keep the original trusted digest for each catalog.
