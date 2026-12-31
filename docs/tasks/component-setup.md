# Install selected SPT components offline

Start with a verified **spt.components/1** delivery and an ordinary user on
Linux x86-64 with Python 3.12. You can add another component later without
retransferring the first. No checkout, package index, daemon or administrator
access is needed for setup. Individual tasks can have their own prerequisites.

The launcher verifies and installs **files**. It never executes a payload,
extracts a tar, loads an image, restarts a service or edits a client
configuration. Run the installed task guide to check the actual workload.

## First visit

Open a Bash terminal in the transferred folder. Get the expected hashes of
`spt` and `catalog.json` from the sender over a separate trusted channel.
Check them before executing any transferred code. A digest provided only on
the same drive as the files cannot establish who sent them.

```bash
set -euo pipefail
read -rp 'Expected launcher SHA-256 > ' launcher_digest
read -rp 'Expected catalog SHA-256 > ' catalog_digest
[[ $launcher_digest =~ ^[0-9a-f]{64}$ && $catalog_digest =~ ^[0-9a-f]{64}$ ]]
printf '%s  spt\n%s  catalog.json\n' "$launcher_digest" "$catalog_digest" | sha256sum --check -
spt=(python3.12 -I "$PWD/spt")
"${spt[@]}" init . --sha256 "$catalog_digest"
```

Keep the verified launcher somewhere private for later visits. The command
above keeps its absolute path in the Bash array for this session. The default
installation directory is `$HOME/.spt`. Use `--root DIR` consistently to
choose another new or empty private directory. Its parent must already
exist. Keep the installation separate from deliveries and user projects.
Use a private local filesystem with atomic rename and directory locks.

1. The wizard lists IDs, purposes, versions, dependencies and payload bytes.
   Enter one or more space-separated IDs. For the example below enter `identity`.
2. Check the versions, paths and space estimate. Type `apply` only after
   reviewing the whole selection. Enter alone cancels. A missing unselected
   payload does not prevent setup.
3. Read the installed guide shown next to each task. In the example, open
   `image-config.md` and verify a known image configuration without Docker.
4. On a later visit run `python3.12 -I /path/to/verified/spt status`. It
   rechecks all active files and prints each guide location. It does not
   show the images and servers of the setup of SPT. `~/spt/scripts/spt images`
   and `~/spt/scripts/spt servers` do. The first visit does not need to be
   repeated.

## See what is installed and what a delivery adds

`"${spt[@]}" tasks` verifies the active files and prints the guide and a first
check for each task, also without the transfer drive. It never runs a check.
With a delivery, `"${spt[@]}" tasks DELIVERY --sha256 DIGEST` also lists each
incoming task on its own: `add`, `update`, `unchanged` or `blocked`, with its
size, the prerequisites it would **include** from the delivery and those that it
would **reuse** from the installation.

This looks at the catalog and at the names and sizes of the parts. It does not
read their contents, so a damaged part of the right size can still pass.
[Preview a selection](#scripted-use) to check the contents. With `--json`,
`data.kind` is `tasks`, `data.available` holds the offers by ID, and
`data.checks` says what was checked.

## Add, replace or roll back

In a fresh incoming directory, get the new trusted catalog SHA-256. With the
previously verified launcher, run `"${spt[@]}" update .` and enter that
digest at the prompt. If you received the example's second delivery,
select `mount-probe`. Its guide requires a trusted local image and a
container engine. The setup verifies the installed `identity` component
and needs only the new package. Existing unrelated tasks keep their paths.
Run the probe commands from the installed `mount-probe` directory that
contains `scripts/` and `docs/`. The guide links to `ghidra-reader.md`,
an optional recipe in the full repository. The example omits that recipe.
The probe works independently with a local image.

An update may instead offer a higher version of a selected component.
Review the full change, including dependencies. A new dependency must
be installed at the exact required version or available in the delivery.
You can omit installed prerequisites from the catalog and transfer.
If the catalog describes a reused version, its metadata and whole-file
hashes must match the installed copy, even for indirect dependencies.
Changing only the transfer part size is fine.
An update that breaks a retained task stops before activation.
Wait for existing jobs to finish before switching versions. Processes
already using an old path are never moved by setup.

Use `"${spt[@]}" rollback` to review and undo the last change. It verifies
the previous files before restoring the selection. Undoing the first install
selects no components. Only one step is available. Repeating an identical
install preserves the prior selection and revision. Published component
directories are retained, including after rollback. Keep application data,
settings, caches and user output outside them. Run packaged Python tools
with `-B` when they import adjacent modules to avoid changing the inventory.

## Scripted use

All subcommands accept `--json` after the command name. This disables
prompts and prints one line in the [form of every SPT answer](answers.md). On exit 0,
`data` has the response and `error` is null. `status` is then `ok`, or `empty` if
nothing is installed or offered. On failure check the nonzero
exit and `error.code` and `error.message`. An inventory or preview is not
an active installation. Check `data.kind` before using the response.

Use the verified launcher array and the first delivery digest above.
This example uses a separate private destination. Stop after preview to
review the plan. Keep the printed plan digest through the approval step.

```bash
state=$(mktemp -d)
request=(init "$PWD" --sha256 "$catalog_digest" --root "$state" --select identity)
"${spt[@]}" "${request[@]}" --json
```

When satisfied with `data.proposed` and `data.changes`, supply the
exact `data.plan_sha256` from that preview.

```bash
read -rp 'Reviewed plan SHA-256 > ' reviewed
"${spt[@]}" "${request[@]}" --apply "$reviewed" --json
"${spt[@]}" status --root "$state" --json
```

- `init` or `update` without `--select` in JSON mode lists
  `data.available` from the pinned catalog. It does not check the payloads.
- A selection previews the complete result, including dependencies.
  Each change is a pair of old and new versions. JSON null means absent.
  `staging_bytes` counts new payload bytes. Allow extra room for metadata,
  filesystem overhead, retained versions and any later image load.
- The plan digest binds the current revision and selection, root, operation,
  requested IDs, incoming catalog and proposed result. Apply rechecks the
  files and free space. Generate a fresh preview after each change.
  An identical selection reports no changes. A stale plan cannot switch state.
- `data.active.identity.path` is the installed task directory.
  `data.active.identity.guide` is the full guide path. `data.revision`
  advances on a change, including rollback. `rollback --root "$state" --json`
  also requires a second call with `--apply` to make the change.

## Make the example deliveries

On a trusted Linux x86-64 sender, start at the reviewed repository root.
Build in a **new, curated source directory**. Every regular file beneath
each component is included. Check the file list and redistribution rights
before transferring. Keep projects, private settings and results separate.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "$work"
one="$work/first"
install -D scripts/image_config_id.py "$one/identity/scripts/image_config_id.py"
install -D examples/component-setup/image-config.md "$one/identity/image-config.md"
install -D LICENSE "$one/identity/LICENSE"
cat > "$one/components.json" <<'JSON'
{
  "identity": {
    "version": 1,
    "title": "Read an offline image configuration ID",
    "requires": {},
    "guide": "image-config.md"
  }
}
JSON
python3.12 -I scripts/spt pack "$one" "$work/initial"

two="$work/second"
install -D scripts/check_runtime_mounts.py "$two/mount-probe/scripts/check_runtime_mounts.py"
install -D docs/tasks/linux-container-access.md "$two/mount-probe/docs/tasks/linux-container-access.md"
install -D LICENSE "$two/mount-probe/LICENSE"
cat > "$two/components.json" <<'JSON'
{
  "mount-probe": {
    "version": 1,
    "title": "Verify Linux file access with a preloaded image",
    "requires": {"identity": 1},
    "guide": "docs/tasks/linux-container-access.md"
  }
}
JSON
python3.12 -I scripts/spt pack "$two" "$work/add-on"
```

Transfer `initial/` first. Each delivery has a starter, launcher, pinned
catalog and separate `parts/ID/` directories. Send both digests independently.
For the later update you need only `add-on/catalog.json` and
`add-on/parts/mount-probe/` when reusing the same verified launcher.
To transfer everything together, put both component folders and both
entries in a single source directory before packing. Selecting the probe
will include its prerequisite. Verify the configuration of a trusted
image archive with the first task before using the matching loaded image
for the probe. Setup does not itself enforce the identity of a running image.

## Packaging rules

Each ID starts with a lowercase ASCII letter and continues with lowercase
letters, digits or hyphens, up to 63 characters. Versions are positive
integers below 2^31. Increase a component version whenever its files,
title, dependencies or guide path change. Pin dependency IDs to exact
versions. Use a short printable title and a nonempty relative guide file.

Use slash-separated relative paths up to 1,024 characters and 32 segments.
Each segment allows 1–160 ASCII letters, digits, spaces, `-`, `.`, `_`,
`+` or `@`. Avoid leading or trailing spaces, `.` and `..` segments,
links and special files. Pack a stable, reviewed tree. Empty directories
and executable permissions do not travel. Invoke scripts through their
interpreters. The launcher is the only executable in the delivery root.

The platform is Linux amd64. The sender is responsible for matching the
actual payloads to that platform. Files are streamed in bounded blocks.
The default part size is 1 GiB. Choose a smaller size with `--part-bytes N`
if needed. Files have at most 100,000 parts each when packing. A catalog
and a saved selection each have an 8 MiB metadata limit. A component can
contain a large image tar, its identity file, scripts and a guide. Setup
treats the archive as an opaque file. It verifies each part in order,
the full file and the installed inventory.

## Troubleshooting

| Message or code | Action |
|---|---|
| `WRONG_CATALOG` or `TRUST_REQUIRED` | Recheck the trusted digest and the selected delivery. |
| `MISSING_PART`, `DAMAGED_PART` or `EXTRA_PART` | Request the named part. Keep different deliveries in separate folders. |
| `DEPENDENCY` | Request the missing version or a compatible set for all affected tasks. |
| `PYTHON` | The selected wheels are for the CPython version in the message. Install that version and run the launcher with it. Nothing changed. |
| `VERSION_CONFLICT` or `DOWNGRADE` | Ask for a corrected higher version or use rollback. |
| `STALE_PLAN` or `BUSY` | Wait for the other setup, then preview again. |
| `PRIVATE_ROOT`, `UNSAFE_PATH` or `FOREIGN_STATE` | Choose a private, user-owned directory without links. Never use a project directory as setup state. |
| `DAMAGED_STATE` or `IO_ERROR` | Check status, paths, permissions and disk space. Attempt rollback if the previous selection is intact. Otherwise restore a verified backup or install in a new root. |

The private root and its parent must remain under your control.
A local writer lock protects cooperating setup commands. The tool stages
files separately and atomically replaces `selection.json` only after
checking the complete target. If interrupted, run status to see what was
activated. An interruption during the very first install can leave a
nonempty root without `selection.json`. If status reports `FOREIGN_STATE`
in this case, leave that directory untouched and retry with a fresh,
empty private `--root`. Incomplete or unselected files can occupy space
without being active. A completed file transfer alone says nothing about a
service's health. Check task results separately.

[Launcher](../../scripts/spt) · [Operator example](../../examples/component-setup/image-config.md) · [Checks](../../tests/test_component_setup.py)
