# Install saved-jobs version 2 with six Python wheels

Use a Linux x86-64 receiver with CPython 3.11, `venv`, SQLite, Bash
and `jq`. Choose the workflow that matches your starting point.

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
Already on version 1? [Update just the client](#update-just-the-client).

## Prepare the two components

On the sender, start at the trusted repository root. Follow
[the reporting profile instructions](../contributing/wheel-profiles.md)
to assemble and verify `reporting` from approved offline wheels. Keep
`verify_py` set to the verifier Python, `folder` to the absolute directory
holding `wheel-profile.json`, `requirements.txt` and `wheels/`, and
`digest` to the approved profile manifest digest. Use fresh output
directories. Build both components from the same code revision.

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
cp --parents -- docs/tasks/reporting-component.md images/schema-validator/schema-validator.py \
    schemas/{job-report,tool-result,artifact-manifest}.schema.json \
    examples/validate-job-report/{valid,invalid}/job-report.json LICENSE "$deps/"
"$verify_py" -I scripts/wheel_profile.py verify reporting "$deps/profile" --manifest-sha256 "$digest"
cat > "$src/components.json" <<'JSON'
{
  "reporting": {
    "version": 1, "title": "Validate a job report with six pinned wheels",
    "requires": {}, "guide": "docs/tasks/reporting-component.md"
  },
  "saved-jobs": {
    "version": 2, "title": "Import a saved program and check cited search results",
    "requires": {"reporting": 1}, "guide": "docs/tasks/saved-job-components.md"
  }
}
JSON
python3.11 -I scripts/spt pack "$src" "$work/delivery" --part-bytes 131072 --json | tee "$work/receipt.json"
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
spt=(python3.11 -I "$device/spt")
request=(init "$PWD" --root "$device/components" --select saved-jobs --sha256 "$catalog_sha" --json)
"${spt[@]}" "${request[@]}" | tee "$device/preview.json"
```

Review the destination and the two proposed guides. Expect `reporting`
version 1 and `saved-jobs` version 2, with no other changes. Stop if
the preview differs. The next block approves exactly those changes.

```bash
plan=$(jq -er 'select(.result.changes == {"reporting":[null,1],"saved-jobs":[null,2]})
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
spt=(python3.11 -I "${launcher:?}")
"${spt[@]}" status --root "${root:?}" --json > "${device:?}/selection.json"
deps=$(jq -er '.result.active.reporting.path' "$device/selection.json")
client=$(jq -er '.result.active["saved-jobs"].path' "$device/selection.json")
printf '%s  %s\n' "$profile_sha" "$deps/profile/wheel-profile.json" | sha256sum --check -
python3.11 -I -m venv "$device/env"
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

From `"$client"`, use `"$py"` in place of `python3.11`. With a fresh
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

## Update just the client

On the sender, use the prepared `src` and `work` from the version 2
build above. Only omit the wheels if the receiver already has the
same verified `reporting` version 1. Keep its manifest digest to compare.

```bash
set -euo pipefail
umask 077
update="$work/client-only"
mkdir "$update"
cp -R -- "$src/saved-jobs" "$update/saved-jobs"
jq '{"saved-jobs": .["saved-jobs"]}' "$src/components.json" > "$update/components.json"
python3.11 -I scripts/spt pack "$update" "$work/upgrade" --part-bytes 131072 --json \
  | tee "$work/upgrade.json"
```

Send `upgrade` and convey the new catalog digest separately. On the
receiver, from inside that directory use the previously verified
`launcher`, `root`, `device`, `profile_sha` and `py`. Set `catalog_sha`
to the trusted **upgrade** digest. Pause jobs before switching clients.

```bash
set -euo pipefail
umask 077
spt=(python3.11 -I "${launcher:?}")
"${spt[@]}" status --root "${root:?}" --json > "${device:?}/before.json"
deps=$(jq -er 'select(.result.active.reporting.version == 1)
                 | .result.active.reporting.path' "$device/before.json")
[[ ${profile_sha:?} =~ ^[0-9a-f]{64}$ && ${catalog_sha:?} =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$profile_sha" "$deps/profile/wheel-profile.json" | sha256sum --check -
request=(update "$PWD" --root "$root" --select saved-jobs --sha256 "$catalog_sha" --json)
"${spt[@]}" "${request[@]}" | tee "$device/upgrade.json"
```

Review the proposed destination and guide. Expect only a move from
`saved-jobs` 1 to 2. If it matches, apply that exact plan.

```bash
plan=$(jq -er 'select(.result.changes == {"saved-jobs":[1,2]})
               | .result.plan_sha256' "$device/upgrade.json")
"${spt[@]}" "${request[@]}" --apply "$plan"
"${spt[@]}" status --root "$root" --json > "$device/selection.json"
client=$(jq -er 'select(.result.active["saved-jobs"].version == 2)
                 | .result.active["saved-jobs"].path' "$device/selection.json")
cd "$client"
sha256sum --check SHA256SUMS
"${py:?}" -B -E -s -m commands.program_job --help
```

Run the citation check with the retained environment. On failure, inspect
`python3.11 -I "$launcher" rollback --root "$root" --json`. Expect only
`{"saved-jobs":[2,1]}`. If approved, repeat with `--apply` and the returned
`result.plan_sha256`. Rollback changes the last file selection only. It
leaves virtual environments, database publications and services alone.
Resolve the current paths with `status` again before resuming work.

Always run clients with `-B` or direct Python bytecode to a separate cache.
A new `__pycache__` in a selected component fails the inventory check.
For a dependency change, deliver the matching pair, install the new
profile in a fresh virtual environment and repeat the citation check.
Keep the previous environment until that passes.
