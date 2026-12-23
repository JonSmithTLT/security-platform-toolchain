# Update one client against an approved full catalog

Use `spt update-checked` on Linux x86-64 when you have a client-only
transfer and must verify the **exact installed prerequisites**. The example
upgrades `saved-jobs` while keeping `reporting`, its environment
and the original data. The first such update starts from `saved-jobs` 5,
because earlier clients need `reporting` 1. To leave those, [move to
version 5](saved-job-components.md#move-from-version-1-2-3-or-4). It needs Python 3.12, Bash, GNU coreutils and `jq`.

An integer can match even when two copies contain different files. The
full catalog supplies the expected descriptors for the new client and
all its prerequisites, including indirect ones. Only the client parts
travel. No wheel download, repack or catalog edit is needed.

Use a verified launcher with `update-checked`. Older launchers reject this
command. Ordinary `update` can reuse an installed dependency by revision
alone when the client catalog omits it. **Never fall back to that command
when this check is required.** Keep the previous launcher for recovery.

## Sender

1. Retain the [approved full delivery](saved-job-components.md#prepare-the-two-components)
   and [client-only delivery](saved-job-components.md#update-just-the-client)
   built from the same release. Set `full` and `upgrade` to the respective
   absolute delivery paths. Set `full_sha` and `client_sha` from each
   approved pack receipt's `result.sha256`. Set `checked_launcher` to the
   approved `scripts/spt` that supports this command and `launcher_sha` to
   its independently recorded SHA-256. A newer launcher has its own digest.
   A historical delivery's launcher digest authenticates only that copy.

```bash
set -euo pipefail
umask 077
for value in "${launcher_sha:?}" "${client_sha:?}" "${full_sha:?}"; do
    [[ $value =~ ^[0-9a-f]{64}$ ]]
done
printf '%s  %s\n' "$launcher_sha" "${checked_launcher:?}" \
    "$full_sha" "${full:?}/catalog.json" "$client_sha" "${upgrade:?}/catalog.json" | sha256sum --check -
```

2. Copy the following into a fresh transfer folder. Keep the reference
   catalog **outside** the client delivery. Send the three approved digests
   together through a separate trusted channel with the expected client
   change. Preserve the original media and receipts.

```bash
send=$(mktemp -d)
mkdir -p "$send/client/parts"
install -m 0600 "$checked_launcher" "$send/spt"
cp -- "$full/catalog.json" "$send/full-catalog.json"
cp -- "$upgrade/catalog.json" "$send/client/catalog.json"
cp -R -- "$upgrade/parts/saved-jobs" "$send/client/parts/"
(cd "$send" && printf '%s  %s\n' "$launcher_sha" spt "$full_sha" full-catalog.json \
    "$client_sha" client/catalog.json | sha256sum --check -)
echo "$send"
```

## Receiver

Pause jobs. Set `media` to the absolute transferred folder and `root` to
the existing component selection root. Restore `launcher_sha`, `client_sha`
and `full_sha` from the trusted channel. Keep the current environment and
a consistent backup of the original state outside the installation. Set
`new` to the approved version of the client.
Save the printed `visit` path. Use one Bash shell through approval.

```bash
set -euo pipefail
umask 077
for value in "${launcher_sha:?}" "${client_sha:?}" "${full_sha:?}"; do
    [[ $value =~ ^[0-9a-f]{64}$ ]]
done
visit=$(mktemp -d "$HOME/checked.XXXXXXXX")
echo "$visit"
install -m 0600 "${media:?}/spt" "$visit/spt"
printf '%s  %s\n' "$launcher_sha" "$visit/spt" | sha256sum --check -
spt=(python3.12 -I "$visit/spt")
"${spt[@]}" status --root "${root:?}" --json > "$visit/before.json"
request=(update-checked "$media/client" --root "$root" --select saved-jobs
         --sha256 "$client_sha" --reference "$media/full-catalog.json"
         --reference-sha256 "$full_sha" --json)
"${spt[@]}" "${request[@]}" | tee "$visit/preview.json"
```

Review the proposed paths, digests and changes. Expect only `saved-jobs`
to change, to version `new`, and the exact `reporting` descriptor already
in `before.json`.
Run the next block only after approving that preview.

```bash
plan=$(jq -er --slurpfile before "$visit/before.json" --arg exe "$launcher_sha" \
    --arg client "$client_sha" --arg full "$full_sha" --argjson new "${new:?}" '
    $before[0].result.active as $active | $active.reporting as $dep |
    .result | select(.command == "update-checked" and .changes == {"saved-jobs":[$active["saved-jobs"].version,$new]}
      and .launcher_sha256 == $exe and .catalog_sha256 == $client and .reference_sha256 == $full
      and .proposed.reporting == $dep and .reused == {"reporting":{"version":$dep.version,"sha256":$dep.sha256}})
    | .plan_sha256' "$visit/preview.json")
printf '%s  %s\n' "$launcher_sha" "$visit/spt" | sha256sum --check -
"${spt[@]}" "${request[@]}" --apply "$plan" | tee "$visit/after.json"
```

Disconnect the transfer. In a fresh shell restore `visit`, `root`, `new`
and the trusted `launcher_sha`. Recheck the installed files and the selection.

```bash
set -euo pipefail
[[ ${launcher_sha:?} =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$launcher_sha" "${visit:?}/spt" | sha256sum --check -
spt=(python3.12 -I "$visit/spt")
"${spt[@]}" status --root "${root:?}" --json > "$visit/reopened.json"
client=$(jq -er --argjson new "${new:?}" --slurpfile before "$visit/before.json" '
    select(.result.active.reporting == $before[0].result.active.reporting
        and .result.active["saved-jobs"].version == $new) |
    .result.active["saved-jobs"].path' "$visit/reopened.json")
(cd "$client" && sha256sum --check SHA256SUMS)
```

Before resuming jobs, use the original Python environment and [replay
a known job](saved-program-jobs.md#exercise-a-scheduled-delivery-offline)
against its original state. Omit `--shared-vectors`. Expect the same
publication, record and cited bytes, with zero new document inputs. Setup
checks files only. If the workload fails, use the [rollback procedure](saved-job-components.md#restore-the-previous-client)
with `launcher="$visit/spt"`, `root` and `visit` before another change.
Rollback restores the previous selection. It leaves databases and Python
environments alone.

## What stops an update

The checked command requires one installed client, a catalog containing
only that client and a separate trusted full catalog. The launcher checks
the ID, integer version, title, guide, exact dependency map, file paths,
lengths and SHA-256 values. Transfer part boundaries may differ between
catalogs. The approval covers both catalog digests, the launcher digest,
current selection, destination, requested client and proposed selection.
Apply repeats the checks. Keep the files stable during both calls.

| Result | Action |
|---|---|
| `MISSING_REFERENCE` or `REFERENCE_MISMATCH` | Get the full catalog matching this client and the installed prerequisites. If those differ, request a compatible set. Never rewrite installed files or receipts. |
| `DEPENDENCY` or `INACTIVE_COMPONENT` | Check the selected client and installed requirements. Use a fresh installation for a different prerequisite set. |
| `WRONG_CATALOG` or `TRUST_REQUIRED` | Confirm both catalog digests independently. |
| `STALE_PLAN` | Recheck the approved launcher, catalogs and current state. Review a new preview. |
| Other failures | See [component troubleshooting](component-setup.md#troubleshooting). |
