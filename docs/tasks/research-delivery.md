# Offline research preview

Use a saved Ghidra program, reopen a cited listing with the reader
stopped, or check a literal at an exact Git commit. The full kit
carries one image and four file components. A smaller selection saves
installation space. Senders can also [transfer only the four file
components](#transfer-only-the-file-jobs). Git needs **no engine**. The existing
bundle remains available. Local batch analysis and custom scripts still
use their original procedures.

**Before following the transferred copy**, obtain the sender's JSON
receipt over an independent trusted channel. From the delivery directory,
compare `sha256sum START-HERE.md` to `result.start_sha256`. Stop on any
difference. Keep that receipt outside the media. A digest on the drive
itself cannot establish trust.

## First visit

Use Linux x86-64 with glibc 2.28 or newer, Python 3.12, Bash, GNU coreutils and `jq`. Use your own
account and private local storage. Set `media` to the absolute delivery
directory and `receipt` to the absolute path of the trusted receipt.
If you select the Ghidra reader, its own guides also call `python3.11`.
Keep the printed `tools` path. The menu checks incoming layout and sizes.
It does not load images, install wheels or run a job.

```bash
set -euo pipefail
umask 077
tools=$(mktemp -d "$HOME/research.XXXXXXXX")
echo "$tools"
root="$tools/components"
launcher="$tools/spt"
install -m 0600 "${receipt:?}" "$tools/receipt.json"
digest() {
    jq -er ".result.$1 | select(test(\"^[a-f0-9]{64}$\"))" "$tools/receipt.json"
}
launcher_sha=$(digest launcher_sha256)
catalog_sha=$(digest sha256)
start_sha=$(digest start_sha256)
install -m 0600 "${media:?}/spt" "$launcher"
(cd "$tools" && printf '%s  spt\n' "$launcher_sha" | sha256sum --check -)
(cd "$media" && printf '%s  catalog.json\n%s  START-HERE.md\n' \
    "$catalog_sha" "$start_sha" | sha256sum --check -)
spt=(python3.12 -I "$launcher")
"${spt[@]}" tasks "$media" --root "$root" --sha256 "$catalog_sha"
```

Choose the full set below or shorten `chosen` before previewing. Always
include `verify`. Use `chosen=(verify source-search)` for Git alone, or
`chosen=(verify saved-jobs)` for saved evidence with reporting. Setup
adds `reporting` 2 for `saved-jobs` 5. Include `ghidra-reader` only when
you need a new capture. Check `result.payload_bytes` in the receipt
for space. Reserve extra room for metadata, image storage, environments
and your data. Preview reads and hashes the selected files.

On an intentional [file-only transfer](#transfer-only-the-file-jobs),
expect only `ghidra-reader` to be blocked with missing parts. Confirm
this scope with the sender. Use `chosen=(verify saved-jobs source-search)`
or a smaller selection. Leave the reader out of the return check too.

```bash
chosen=(verify saved-jobs source-search ghidra-reader)
request=(init "$media" --root "$root" --sha256 "$catalog_sha" --select "${chosen[@]}" --json)
"${spt[@]}" "${request[@]}" | tee "$tools/preview.json"
```

Review the root, changes, versions and guides. For a full installation
expect five additions. Stop on any unexpected choice. Run this block only
to approve that plan. A changed plan requires another review.

```bash
plan=$(jq -er --slurpfile trusted "$tools/receipt.json" '
    .result | select(.proposed.verify and
      (.proposed | to_entries | all(.value.sha256 == $trusted[0].result.component_sha256[.key])))
    | .plan_sha256' "$tools/preview.json")
"${spt[@]}" "${request[@]}" --apply "$plan" | tee "$tools/installed.json"
```

## Verify and return without the drive

Disconnect the media. In a fresh shell restore `tools` to the retained
private directory. Use the same trusted receipt, launcher and installation
root. For a subset, replace `selection=()` with `selection=(--select
source-search)` or the other task IDs you chose. Include only task IDs
after `--select`. The verifier itself must be installed. The default
checks all four tasks. Check the scope and omissions before relying on
a partial result.

```bash
set -euo pipefail
umask 077
root="${tools:?}/components"
launcher="$tools/spt"
digest() {
    jq -er ".result.$1 | select(test(\"^[a-f0-9]{64}$\"))" "$tools/receipt.json"
}
launcher_sha=$(digest launcher_sha256)
verify_sha=$(digest component_sha256.verify)
script_sha=$(digest verifier_sha256)
profile_sha=$(digest profile_sha256)
(cd "$tools" && printf '%s  spt\n' "$launcher_sha" | sha256sum --check -)
spt=(python3.12 -I "$launcher")
"${spt[@]}" tasks --root "$root"
"${spt[@]}" status --root "$root" --json > "$tools/selection.json"
checks=$(jq -er --arg sha "$verify_sha" \
    '.result.active.verify | select(.sha256 == $sha) | .path' "$tools/selection.json")
(cd "$checks" && printf '%s  delivery_verify.py\n' "$script_sha" | sha256sum --check -)
selection=()
python3.12 -I "$checks/delivery_verify.py" --root "$root" --launcher "$launcher" \
    --launcher-sha256 "$launcher_sha" --verify-sha256 "$verify_sha" \
    "${selection[@]}" --json | tee "$tools/verification.json"
jq -r '.result.active[] | .guide' "$tools/selection.json"
```

Check `status=ok`, the IDs in `result.checked`, `result.omitted` and
`result.other_active`. Keep the selection stable during use. Read
`GUIDE.md`, `inventory.json`, `bom.cdx.json`, `NOTICES.md` and `LICENSE`
in `$checks`. The inventory and CycloneDX file list cover the four
tasks. The catalog binds `verify` separately to avoid a
self-checksum. The external receipt authenticates the outer files.
File integrity alone cannot establish that a workload ran.

## Do useful work

Read the installed guides printed above. Keep projects, credentials,
environments, exports, indexes and results outside `root`. Always use
`-B` for installed Python packages. A new bytecode cache changes the
verified selection. When switching tasks, start a fresh shell with the
same `tools` and repeat the return check.

| Task | First proof and next action |
|---|---|
| `source-search` | Use Git in `/usr/bin` or `/bin` and writable `/tmp`. Follow **Start each visit here** and **Check two commits**. Expect two same-name matches, a literal at line 11 in A, its absence in B, and the replacement at line 11 in B. Check both blobs independently. |
| `reporting` | Use CPython 3.12 with `venv`. Check the profile digest against the separately approved reporting digest. Install the six wheels offline in a fresh environment and try the valid and invalid reports in the reporting guide. |
| `ghidra-reader` | Set `state="$root"`, `engine=podman` or `engine=docker` matching the sender, and use `docs/tasks/reader-component.md` under the active reader path. Follow **Load the active image** explicitly. Check the identity, doctor and mount probe. The local C example requires `cc` and performs import with analysis disabled. The recovery guide, when present, adds a separate checkpoint exercise. |
| `saved-jobs` | With `venv` and SQLite available, set `device=$(mktemp -d "$HOME/saved.XXXXXXXX")`. Follow **Install and check** with the verified `launcher`, `root` and `profile_sha`. Keep the resulting `client` and `py` paths. An existing approved export with controls can go straight to local import. |

For the complete capture and import exercise, select both `ghidra-reader`
and `saved-jobs`. The reader alone can export, but the capture instructions
in `docs/tasks/program-import.md` belong to the client. For separate hosts
bring a verified copy of that guide to the reader host, then transfer the
immutable export and separately approved controls to the client.

For a new capture, use a synthetic program on an authorized lab server.
In the reader shell follow **Read a saved program**. Browse to the exact
repository, path and current saved revision. Keep the product version
separate from the saved revision. Use the installed client's
`docs/tasks/program-import.md` section **Capture and approve the input**
in that shell. Check the first record, listing count and digests. Retain
the immutable export and separately approved controls. Save the paths
`inputs` and `approval` and all eight values of the `first` array before
leaving the reader shell. Adjust both paths if moving to another host.
No settings or passwords belong in the delivery.

Stop the reader. In the verified client shell run `cd "$client"` and
`export PATH="$(dirname "$py"):$PATH"`. Restore the `first` array from
the capture instructions. Follow **Hold a candidate, then publish and
search** in the import guide. Use fresh private state. Repeat the known
query from the original publication after detaching the media and check
the same record, revision and cited bytes. Preserve the controls, state
and receipt paths. To return after publication, restore `client`, `py`,
`state`, `store` and the `first` array. Use that client directory and
environment. Define only the `exercise()` function from the import guide,
then run `exercise search 1 "${first[@]}"` for this unchanged example.
Running the entire hold block again creates fresh state and tries to
replace the original review. This exercise covers listed functions with a test
encoder. It cannot prove semantic ranking or tie a Git revision to a
binary. Record uncertain links separately.

## Sender

Use a reviewed source tree on Linux x86-64 with Python 3.12, glibc
supporting `renameat2` and local storage supporting atomic no-replace
rename. Keep inputs stable. Use the following original sender procedures
from the same reviewed launcher revision.

| Input | Trusted procedure in the source tree |
|---|---|
| `reader` | `docs/tasks/reader-component.md` or the recovery variant in `docs/tasks/ghidra-recovery.md`. Retain the approved profile, receipt, archive and component revision. |
| `saved` | **Prepare the two components** in `docs/tasks/saved-job-components.md`. Verify the reporting profile independently first. Keep the full pair and client-only update delivery separate. |
| `source` | `docs/tasks/source-component.md` with its exact two-commit sample bundle. Retain the accepted bytes. |

Use complete, unmodified pack directories and each approved receipt's
`result.sha256`. Do not derive expected hashes from incoming media.
Reserve roughly twice the input payload size as free working space
besides those directories. Choose new, distinct output and receipt paths
outside the inputs. Keep the receipt outside the transfer. The example
uses `verify` revision 1 only for the first accepted verification file
set. Raise it for any change to
those files, including guide, inventory or evidence changes. Never
relabel existing payloads. Keep the original integer revisions separate
from release versioning.

```bash
set -euo pipefail
umask 077
(
set -o noclobber
python3.12 -I -B scripts/research_delivery.py \
    --reader "${reader:?}" --reader-sha256 "${reader_sha:?}" \
    --saved "${saved:?}" --saved-sha256 "${saved_sha:?}" \
    --source "${source:?}" --source-sha256 "${source_sha:?}" \
    --delivery "${output:?}" --verify-version 1 --json > "${receipt:?}"
)
jq -e '.status == "ok" and (.result.component_sha256 | length == 5)' "$receipt"
```

If the command fails, inspect the new receipt's `error.code` and
`error.message` if present. Keep prior receipts and use a new path on
retry. The composer checks input parts and files, then uses the original
packer with one common split size (default 128 MiB, override with
`--part-bytes N`). It checks all four material descriptors after packing.
It never runs received code or loads images. `result.transfer_bytes`
counts all output file bytes, excluding filesystem overhead. Compare
`result.profile_sha256` to the previously approved reporting manifest.
Retain the original catalogs, build records and receipt. Check the
license, notice and source obligations of the exact image and wheels
before distributing them. Supply any required additional materials
separately. Transfer only the new directory as the pilot. Send the JSON
receipt independently and tell the recipient how to authenticate
`START-HERE.md` before using it.

### Transfer only the file jobs

For a host with a saved export or Git checkout, leave the image on the
sender. This option uses the same approved full catalog and inventory.
Keep the complete delivery for later. In the sender shell, set `output`
to the completed directory and `receipt` to the trusted receipt above.

```bash
set -euo pipefail
umask 077
transfer=$(mktemp -d)
echo "$transfer"
mkdir "$transfer/parts"
cp -- "${output:?}"/{catalog.json,spt,START-HERE.md} "$transfer/"
cp -R -- "$output"/parts/{verify,reporting,saved-jobs,source-search} "$transfer/parts/"
catalog_sha=$(jq -er '.result.sha256' "${receipt:?}")
python3.12 -I scripts/spt tasks "$transfer" --sha256 "$catalog_sha" \
    --root "$transfer.uninstalled" --json | jq -e '
    .result.available | .["ghidra-reader"].issue.code == "MISSING_PART"
    and ([.[] | select(.action == "add")] | length == 4)'
```

Send just the printed directory. Tell the recipient separately that
the reader was omitted and provide the same trusted receipt. Compare
the sum of file lengths against `result.file_only_bytes`. The complete
kit size is `result.transfer_bytes`. The layout check above does not
hash parts. Follow **First visit** to verify the desired contents.
Keep the starter, launcher and catalog even for a smaller installation.

## Change one client and recover

Use this for a later client that needs the same reporting revision as
the installed one. A clean install has client 5, the first for reporting
2. To leave client 4 or earlier, use a new installation as in **Move from
version 1, 2, 3 or 4** of the saved-jobs guide. Before you change the
client, keep the environment, settings, a consistent backup and a known
citation. Never create an older revision by editing a catalog.

Compare the complete reporting material digest from the installed
`status --json` field `result.active.reporting.sha256` with the trusted
combined receipt's `result.component_sha256.reporting`. Even a line
ending change in `LICENSE` can cause `REFERENCE_MISMATCH` with identical
wheels. When reproducing an approved LF archive, use
`git -c core.autocrlf=false -c core.eol=lf archive` on the original
revision and verify the result against the original receipt. If the
digests still differ, request matching media. Never edit installed
files, normalize an accepted payload or relabel a revision to force a match.

On the sender, use **Update just the client** in the saved-jobs guide
to pack the new client from the exact same approved sources. Transfer only its
`catalog.json` and `parts/saved-jobs` as `client/`, plus the approved
combined catalog as `full-catalog.json` **outside** `client/`. Send
their independent hashes separately. No image or reporting wheels need
to cross again. Preserve the old delivery and launcher.

Pause jobs. Set `launcher` to the independently verified research
launcher supporting `update-checked`. Set `launcher_sha` to the independent launcher digest
and keep the original Python environment in `py`.
Set `change` to the new transfer directory, `root` to
the existing installation, `client_sha` to the approved client catalog
digest, `full_sha` to the combined catalog digest and `new` to the
approved client revision. Save the printed
visit path.

```bash
set -euo pipefail
umask 077
visit=$(mktemp -d "$HOME/change.XXXXXXXX")
echo "$visit"
spt=(python3.12 -I "${launcher:?}")
[[ ${launcher_sha:?} =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$launcher_sha" "$launcher" | sha256sum --check - >/dev/null
"${spt[@]}" status --root "${root:?}" --json > "$visit/before.json"
update=(update-checked "${change:?}/client" --root "$root" --select saved-jobs \
        --sha256 "${client_sha:?}" --reference "$change/full-catalog.json" \
        --reference-sha256 "${full_sha:?}" --json)
"${spt[@]}" "${update[@]}" | tee "$visit/preview.json"
```

Check the launcher and both catalog digests and the reused reporting
digest against the trusted records. Expect only the client to change.
After approval, apply and disconnect the media.

```bash
plan=$(jq -er --slurpfile old "$visit/before.json" --arg exe "$launcher_sha" --argjson new "${new:?}" '
    $old[0].result.active as $active | $active.reporting as $dep |
    .result | select(.changes == {"saved-jobs":[$active["saved-jobs"].version,$new]} and .launcher_sha256 == $exe
      and .proposed.reporting == $dep and .reused == {"reporting":{"version":$dep.version,"sha256":$dep.sha256}})
    | .plan_sha256' "$visit/preview.json")
printf '%s  %s\n' "$launcher_sha" "$launcher" | sha256sum --check -
"${spt[@]}" "${update[@]}" --apply "$plan" | tee "$visit/changed.json"
"${spt[@]}" status --root "$root" --json > "$visit/after.json"
client=$(jq -er --argjson new "$new" '.result.active["saved-jobs"] | select(.version == $new) | .path' "$visit/after.json")
cd "$client"
sha256sum --check SHA256SUMS
```

Use the original environment and this newly active directory.
Reopen the same citation under the original settings, without
`--shared-vectors`. An earlier inventory can now report a mismatch.
Use a new matching verification component to certify a changed set or
restore the original selection. Never edit the installed inventory.
Do not make another selection change before deciding on rollback.

To undo the last selection, preview and confirm the exact prior paths.

```bash
undo=(rollback --root "$root" --json)
printf '%s  %s\n' "$launcher_sha" "$launcher" | sha256sum --check -
"${spt[@]}" "${undo[@]}" | tee "$visit/rollback.json"
```

Only after reviewing that preview, restore and verify the selection.

```bash
plan=$(jq -er --slurpfile old "$visit/before.json" '
    select(.result.proposed == $old[0].result.active) | .result.plan_sha256' "$visit/rollback.json")
printf '%s  %s\n' "$launcher_sha" "$launcher" | sha256sum --check -
"${spt[@]}" "${undo[@]}" --apply "$plan"
"${spt[@]}" status --root "$root" --json > "$visit/restored.json"
client=$(jq -er --slurpfile old "$visit/before.json" '
    select(.result.active == $old[0].result.active) |
    .result.active["saved-jobs"].path' "$visit/restored.json")
cd "$client"
sha256sum --check SHA256SUMS
```

Check the original citation again. Rollback restores one file selection.
Images, environments, databases and services keep their own state. For a
damaged transfer replace the affected parts and repeat the preview. For
a stale plan verify status and review again. For a mismatched prerequisite
request the approved full pair. Never bypass `update-checked` with an
ordinary partial update.
