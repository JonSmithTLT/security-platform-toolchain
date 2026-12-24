# Install saved-jobs version 5 with six Python wheels

Use a Linux x86-64 receiver with glibc 2.28 or newer, such as Rocky
Linux 8, and CPython 3.12, `venv`, SQLite, Bash and `jq`. Choose the workflow that matches your starting point.

| Input | First task |
|---|---|
| [Saved function export](reader-component.md) with independent controls | [Import and check a citation locally](program-import.md). |
| Approved export, matching keyword index and `import.json` from `import --with-index-sha256` | [Replay a scheduled job offline](saved-program-jobs.md). |
| Approved export, controls and a permitted model endpoint | [Resume and publish from the command line](program-job.md). [Measure retrieval](program-relevance.md) before deciding to publish. |

The Ghidra reader can stay on the machine that reaches the server.
Keep the source selection, original manifest digest, reader identity,
controls, snapshots, receipts and state outside the installation.
Keep model configuration and credentials off the transfer media.
Reopening saved evidence needs no image engine or package index.
Already on version 1, 2, 3 or 4? [Move to version 5](#move-from-version-1-2-3-or-4)
in a new installation. Version 3 introduced a single verified scan for up to 32
[retrieval questions](program-relevance.md). Version 4 keeps this behavior and adds
[optional shared vectors](#try-shared-vectors-in-fresh-state) for repeated
revisions of one program. Version 5 behaves like version 4 and runs on
CPython 3.12. It needs `reporting` version 2, whose wheels are for 3.12.

**Keep existing data in the default format.** Selecting version 5 leaves
existing data alone. Omit `--shared-vectors` when reopening that state.
Use a new empty state directory to try shared storage. Earlier clients
cannot use it. Retain the old paths, settings and consistent backups
until you decide which collection to use.

## Prepare the two components

On the sender, start at the trusted repository root. Follow
[the reporting profile instructions](../contributing/wheel-profiles.md)
to assemble and verify `reporting` from approved offline wheels. Keep
`verify_py` set to the verifier Python, `folder` to the absolute directory
holding `wheel-profile.json`, `requirements.txt` and `wheels/`, and
`digest` to the approved profile manifest digest. Use fresh output
directories. Build both components from the same code revision.
Use version 5 for this client file set. To reproduce version 3, use its
original approved sources and guide together.

```bash
set -euo pipefail
umask 077
"$verify_py" -I scripts/wheel_profile.py verify reporting "${folder:?}" --manifest-sha256 "${digest:?}"
work=$(mktemp -d)
src="$work/source"
client="$src/saved-jobs"
deps="$src/reporting"
mkdir -p "$client" "$deps"
mapfile -t files < <(cat commands/saved_search.files commands/saved_vectors.files commands/saved_jobs.files)
files+=(docs/tasks/ghidra-export.md docs/tasks/saved-vector-recovery.md docs/tasks/saved-program-jobs.md
        docs/tasks/reader-component.md docs/tasks/ghidra-reader.md docs/tasks/ghidra-server.md
        docs/tasks/ghidra-data.md docs/tasks/linux-container-access.md
        docs/tasks/program-import.md docs/tasks/program-job.md docs/tasks/program-relevance.md
        docs/tasks/embedding-client.md docs/tasks/saved-job-components.md docs/tasks/reporting-component.md
        docs/tasks/component-setup.md docs/contributing/wheel-profiles.md LICENSE)
cp --parents -- "${files[@]}" "$client/"
(cd "$client" && sha256sum "${files[@]}" > SHA256SUMS)
cp -R -- "$folder" "$deps/profile"
cp --parents -- docs/tasks/reporting-component.md commands/file_jobs/workers/schema-validator.py \
    schemas/{job-report,tool-result,artifact-manifest}.schema.json \
    examples/validate-job-report/{valid,invalid}/job-report.json LICENSE "$deps/"
"$verify_py" -I scripts/wheel_profile.py verify reporting "$deps/profile" --manifest-sha256 "$digest"
cat > "$src/components.json" <<'JSON'
{
  "reporting": {
    "version": 2, "title": "Validate a job report with six pinned wheels",
    "requires": {}, "guide": "docs/tasks/reporting-component.md"
  },
  "saved-jobs": {
    "version": 5, "title": "Import a saved program and check cited search results",
    "requires": {"reporting": 2}, "guide": "docs/tasks/saved-job-components.md"
  }
}
JSON
python3.12 -I scripts/spt pack "$src" "$work/delivery" --part-bytes 131072 --json | tee "$work/receipt.json"
echo "$work/delivery"
```

Check for `status=ok`. Send only `delivery` as the software transfer.
Convey `result.launcher_sha256`, `result.sha256` and the profile `digest`
over a trusted channel. Send a readable copy of this guide for scripted
use or point the receiver to `START-HERE.md` in the delivery for interactive
setup. The receiver can select [only the reporting wheels](reporting-component.md)
or the client with its prerequisite. The client does not require
the full Python mirror or a model SDK. A real embedding callback can
have its own dependencies. The packaged guides include links back to
the source repository for building and integration.

## Select both components

Already selected `saved-jobs` via `START-HERE.md`? Skip to
[Install and check](#install-and-check).

From inside the delivery, set `launcher_sha`, `catalog_sha` and
`profile_sha` to the three independently trusted values, in order.
Use a new private parent outside the delivery. Save its path for the
next session. The JSON preview and interactive launcher use the same
plan. For an interactive run, follow [component setup](component-setup.md).

```bash
set -euo pipefail
umask 077
for value in "${launcher_sha:?}" "${catalog_sha:?}" "${profile_sha:?}"; do
    [[ $value =~ ^[0-9a-f]{64}$ ]]
done
device=$(mktemp -d "$HOME/saved-tools.XXXXXXXX")
echo "$device"
install -m 0600 spt "$device/spt"
printf '%s  %s\n' "$launcher_sha" "$device/spt" "$catalog_sha" "$PWD/catalog.json" | sha256sum --check -
spt=(python3.12 -I "$device/spt")
request=(init "$PWD" --root "$device/components" --select saved-jobs --sha256 "$catalog_sha" --json)
"${spt[@]}" "${request[@]}" | tee "$device/preview.json"
```

Review the destination and the two proposed guides. Expect `reporting`
version 2 and `saved-jobs` version 5, with no other changes. Stop if
the preview differs. The next block approves exactly those changes.

```bash
plan=$(jq -er 'select(.result.changes == {"reporting":[null,2],"saved-jobs":[null,5]})
               | .result.plan_sha256' "$device/preview.json")
"${spt[@]}" "${request[@]}" --apply "$plan"
launcher="$device/spt"
root="$device/components"
```

## Install and check

For the scripted path, continue in the same shell. For an installation
made with `START-HERE.md`, set `launcher` to the absolute path to your
retained verified launcher and `root` to your existing selection root
(default `$HOME/.spt`). Set `profile_sha` to the trusted reporting digest.
Set `device` to a new private directory outside `root`, for example with
`device=$(mktemp -d "$HOME/saved-tools.XXXXXXXX")`. Save its path.

```bash
set -euo pipefail
umask 077
[[ ${profile_sha:?} =~ ^[0-9a-f]{64}$ ]]
spt=(python3.12 -I "${launcher:?}")
"${spt[@]}" status --root "${root:?}" --json > "${device:?}/selection.json"
deps=$(jq -er 'select(.result.active.reporting.version == 2)
               | .result.active.reporting.path' "$device/selection.json")
client=$(jq -er 'select(.result.active["saved-jobs"].version == 5)
                 | .result.active["saved-jobs"].path' "$device/selection.json")
printf '%s  %s\n' "$profile_sha" "$deps/profile/wheel-profile.json" | sha256sum --check -
python3.12 -I -m venv "$device/env"
py="$device/env/bin/python"
pip=("$py" -I -m pip --isolated --disable-pip-version-check --no-cache-dir)
"${pip[@]}" install --no-index --only-binary=:all: --require-hashes \
    --find-links "$deps/profile/wheels" -r "$deps/profile/requirements.txt"
"${pip[@]}" check
cd "$client"
sha256sum --check SHA256SUMS
"$py" -B -E -s -m commands.program_job --help
"$py" -B -E -s -m commands.saved_job_demo --help
```

From `"$client"`, use `"$py"` in place of `python3.12`. With a fresh
capture, [import and check the first hit](program-import.md) locally or
[run the operator](program-job.md) with an approved endpoint. Keep the
receipts separate. The local walkthrough nests its receipt in `review.json`.
The operator writes a bare receipt.

Use the [scheduled demo](saved-program-jobs.md#exercise-a-scheduled-delivery-offline)
only with an existing keyword index and the wrapped `import.json` from
`import --with-index-sha256`. Replaying that job should reuse all document
inputs. For a changed annotation, compare the old and new evidence bytes.
The deterministic demo checks citations. It cannot measure relevance
for an unfamiliar question.

## Move from version 1, 2, 3 or 4

These versions use `reporting` version 1, whose wheels are for CPython
3.11. Version 5 needs other wheels and another environment. Install it
beside the old one, so that you can go back at any time.

1. Install `python3.12`. Pause jobs and back up the state directory.
2. Follow [Select both components](#select-both-components) and
   [Install and check](#install-and-check). They make a new `device`
   directory with its own component root and environment. The old
   installation stays as it is.
3. Set the paths of your existing state, exports, controls and settings.
   They are outside both installations, and version 5 reads them unchanged.
   Repeat a known search and compare the job, publication, record, source
   revision and cited bytes.
4. Resume jobs with the new `client` and `py`. Use one client at a time on
   the same state. Remove the old installation when you no longer need it.

To go back, pause jobs and use the old `client` and `py` with the same state.
## Update just the client

Use this for a later client that needs the same `reporting` version as the
one you have. Version 5 is the first client for `reporting` version 2, so the
first such update starts from version 5. On the sender, `src` and `work` come
from the build of the new client. Omit the wheels only when the receiver has
the same verified `reporting` version. Compare the approved profile digest on
both sides.

```bash
set -euo pipefail
umask 077
update="$work/client-only"
mkdir "$update"
cp -R -- "$src/saved-jobs" "$update/saved-jobs"
jq '{"saved-jobs": .["saved-jobs"]}' "$src/components.json" > "$update/components.json"
python3.12 -I scripts/spt pack "$update" "$work/upgrade" --part-bytes 131072 --json \
  | tee "$work/upgrade.json"
```

Send `upgrade` and convey the new catalog digest and client version
separately. On the receiver, pause jobs. Start inside that directory. Restore
`launcher`, `root`, `device` and `py` to the absolute paths from the previous
install. Keep its trusted `profile_sha`, set `catalog_sha` to the trusted
**upgrade** digest and set `new` to the client version in it. Keep the old
data available.

With the current verified launcher you can first run
`python3.12 -I "$launcher" tasks . --sha256 "$catalog_sha" --root "$root"`.
Expect an update to `saved-jobs` and `Reuse installed reporting v2`.
If the prerequisite is missing, request both components.

```bash
set -euo pipefail
umask 077
spt=(python3.12 -I "${launcher:?}")
visit=$(mktemp -d "${device:?}/change.XXXXXXXX")
echo "$visit"
"${spt[@]}" status --root "${root:?}" --json > "$visit/before.json"
old=$(jq -er '.result.active["saved-jobs"].version | select(. >= 5)' "$visit/before.json")
deps=$(jq -er 'select(.result.active.reporting.version == 2)
               | .result.active.reporting.path' "$visit/before.json")
[[ ${profile_sha:?} =~ ^[0-9a-f]{64}$ && ${catalog_sha:?} =~ ^[0-9a-f]{64}$ && ${new:?} =~ ^[0-9]+$ ]]
printf '%s  %s\n' "$profile_sha" "$deps/profile/wheel-profile.json" | sha256sum --check -
"${py:?}" -I -m pip --isolated --disable-pip-version-check check
request=(update "$PWD" --root "$root" --select saved-jobs --sha256 "$catalog_sha" --json)
"${spt[@]}" "${request[@]}" | tee "$visit/upgrade.json"
```

Review the proposed destination and guide. Expect only `saved-jobs` to
change, from the old version to the new one.
Apply only after reviewing this exact plan.

```bash
plan=$(jq -er --argjson old "$old" --argjson new "$new" 'select(.result.changes == {"saved-jobs":[$old,$new]})
               | .result.plan_sha256' "$visit/upgrade.json")
"${spt[@]}" "${request[@]}" --apply "$plan"
"${spt[@]}" status --root "$root" --json > "$visit/after.json"
client=$(jq -er --arg deps "$deps" --argjson new "$new" 'select(.result.active.reporting.path == $deps
               and .result.active["saved-jobs"].version == $new)
               | .result.active["saved-jobs"].path' "$visit/after.json")
cd "$client"
sha256sum --check SHA256SUMS
"$py" -B -E -s -m commands.program_job --help
```

Use `"$py"` in place of `python3.12` to [check a known citation](program-import.md#hold-a-candidate-then-publish-and-search).
Use fresh test state. Copy only the approved `doctor.json`, `page.json`
and `export.json` into a new private controls directory. Restore `first`
with that path, the original export parent and the approved selection.
Stop after `hold` and check that the record, source revision and bytes
agree. If you have the version 1 inputs, you can instead
[replay the scheduled example](saved-program-jobs.md#exercise-a-scheduled-delivery-offline)
with your original index and wrapped receipt. Keep that receipt separate
from new operator receipts. Version 3 and later require a unique first hit
for publication checks. A tie needs investigation before publishing.

For an existing collection in the default format, omit `--shared-vectors` and repeat
a known search with the original settings. Compare the job, publication,
record, source revision and cited bytes. Check the new storage option
[separately](#try-shared-vectors-in-fresh-state) before using real data.

## Restore the previous client

For a failed workload check, keep jobs paused. Restore the paths above
and `visit` if you changed shells. Preview the last change before any
other updates. Only one rollback is available.

```bash
set -euo pipefail
umask 077
spt=(python3.12 -I "${launcher:?}")
old=$(jq -er '.result.active["saved-jobs"].version' "${visit:?}/before.json")
new=$(jq -er '.result.active["saved-jobs"].version' "$visit/after.json")
undo=(rollback --root "${root:?}" --json)
"${spt[@]}" "${undo[@]}" | tee "$visit/rollback.json"
```

Expect only `saved-jobs` to change, from the new version back to the old
one, and the original paths. If you approve, restore and verify that
selection.

```bash
plan=$(jq -er --argjson old "$old" --argjson new "$new" --slurpfile before "$visit/before.json" '
  select(.result.changes == {"saved-jobs":[$new,$old]} and
         .result.proposed == $before[0].result.active) | .result.plan_sha256' "$visit/rollback.json")
"${spt[@]}" "${undo[@]}" --apply "$plan"
"${spt[@]}" status --root "$root" --json > "$visit/restored.json"
client=$(jq -er --slurpfile before "$visit/before.json" '
  select(.result.active == $before[0].result.active)
  | .result.active["saved-jobs"].path' "$visit/restored.json")
cd "$client"
sha256sum --check SHA256SUMS
```

Check the restored client's workload before resuming work.
Rollback restores the selected files. It leaves virtual environments,
database publications and services alone. Select the original state
directory and settings and check the same published citation. Clients
before version 4 cannot read shared vector state, so keep it separate.
To return to a prior job within that state, use
[publication rollback](program-job.md#refresh-and-restore) with
version 4 or later and the same storage flag.

Always run clients with `-B` or direct Python bytecode to a separate cache.
A new `__pycache__` in a selected component fails the inventory check.
For a dependency change, deliver the matching pair, install the new
profile in a fresh virtual environment and repeat the citation check.
Keep the previous environment until that passes.

## Try shared vectors in fresh state

While version 4 or later is selected, use the [scheduled demo](saved-program-jobs.md)
with two approved revisions, their immutable keyword indexes and the
wrapped [import and refresh receipts](ghidra-export.md#refresh-one-saved-listing).
Restore `client` and `py` from installation. Set `jobs` to the export
parent and `store` to the keyword index directory. Replace the example
selection and revision numbers with your independent controls. This
offline example uses a deterministic test encoder and publishes only
inside the new trial directory.

```bash
set -euo pipefail
umask 077
cd "${client:?}"
sha256sum --check SHA256SUMS
trial=$(mktemp -d "$HOME/saved-shared.XXXXXXXX")
echo "$trial"
mkdir -m 700 "$trial/state"
demo=("${py:?}" -B -E -s -m commands.saved_job_demo --shared-vectors
      --state "$trial/state" --store "${store:?}" --server weather-lab
      --repository Weather --path /products/v1/temperature)
"${demo[@]}" "${jobs:?}/reading-001" --receipt "$jobs/import.json" --revision 4 \
  --job first --expected-revision 0 > "$trial/first.json"
next=("$jobs/reading-002" --receipt "$jobs/refresh.json" --revision 5
      --job second --expected-revision 1)
"${demo[@]}" "${next[@]}" > "$trial/second.json"
"${demo[@]}" "${next[@]}" > "$trial/replay.json"
jq -es '.[0].result as $a | .[1].result as $b |
  $a.publication == {"job_id":"second","revision":2} and
  $a.verified > 0 and $a.verified == $a.point_writes_this_run and
  $a.vector_writes_this_run + $a.vector_reuses_this_run == $a.verified and
  $b.hit == $a.hit and $b.publication == $a.publication and
  $b.document_inputs_this_run == 0 and $b.point_writes_this_run == 0 and
  $b.vector_writes_this_run == 0 and $b.vector_reuses_this_run == 0' \
  "$trial/second.json" "$trial/replay.json"
jq '.result | {source,hit,document_inputs_this_run,point_writes_this_run,
    vector_writes_this_run,vector_reuses_this_run}' "$trial/second.json"
```

Expect `true`. Compare the hit and evidence with the approved second
revision. If one annotation changes one rendered input among 33 functions
and the other 32 are unchanged, expect 1 document input, 1 new vector,
32 reuses and 33 point memberships. Every membership still needs a
revision-specific citation. For a real encoder, plan a fresh initial
import and use [the same storage option](saved-vector-recovery.md#choose-how-to-store-vectors)
on every command for its new directory.
