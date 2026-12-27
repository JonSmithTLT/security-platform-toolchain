# Check the reporting wheels without a checkout

Use this when you only need to validate job reports. The component
includes the SPT validator, three schemas, two sample reports and six
verified reporting wheels. It needs Linux x86-64 with glibc 2.28 or newer,
such as Rocky Linux 8, CPython 3.12 with `venv`, Bash and `jq`. The launcher
stops before it writes anything if you run it with another Python.
It runs locally without a package index or an image engine.

## Select reporting

If `reporting` is already selected, skip to [Test two reports](#test-two-reports).

For a first visit open Bash inside the delivery. Set `launcher_sha`,
`catalog_sha` and `profile_sha` from the sender's independently trusted
launcher, catalog and reporting profile digests. Save the printed device
path. The following command previews the choice.

```bash
set -euo pipefail
umask 077
for value in "${launcher_sha:?}" "${catalog_sha:?}" "${profile_sha:?}"; do
    [[ $value =~ ^[0-9a-f]{64}$ ]]
done
device=$(mktemp -d "$HOME/report-tools.XXXXXXXX")
echo "$device"
install -m 0600 spt "$device/spt"
printf '%s  %s\n' "$launcher_sha" "$device/spt" "$catalog_sha" "$PWD/catalog.json" | sha256sum --check -
spt=(python3.12 -I "$device/spt")
request=(init "$PWD" --root "$device/components" --select reporting --sha256 "$catalog_sha" --json)
"${spt[@]}" "${request[@]}" | tee "$device/preview.json"
```

Confirm the destination and that `reporting` version 4 is the only
change. Stop if the plan differs. Then approve that exact preview.

```bash
plan=$(jq -er 'select(.result.changes == {"reporting":[null,4]}) | .result.plan_sha256' "$device/preview.json")
"${spt[@]}" "${request[@]}" --apply "$plan"
launcher="$device/spt"
root="$device/components"
```

## Test two reports

For the scripted path, keep the variables above. For an existing interactive
installation, set `launcher` to the absolute path to your retained verified
launcher and `root` to the installation root (default `$HOME/.spt`).
Set `profile_sha` to the trusted profile digest. Use a new private
directory outside the installation, for example with
`device=$(mktemp -d "$HOME/report-tools.XXXXXXXX")`. Work in a fresh
virtual environment. Save its path if you want to use the wheels again.

```bash
set -euo pipefail
umask 077
[[ ${profile_sha:?} =~ ^[0-9a-f]{64}$ ]]
python3.12 -I "${launcher:?}" status --root "${root:?}" --json > "${device:?}/reporting.json"
deps=$(jq -er '.result.active.reporting.path' "$device/reporting.json")
printf '%s  %s\n' "$profile_sha" "$deps/profile/wheel-profile.json" | sha256sum --check -
env_dir=$(mktemp -d "$device/reporting-env.XXXXXXXX")
echo "$env_dir"
python3.12 -I -m venv "$env_dir"
py="$env_dir/bin/python"
pip=("$py" -I -m pip --isolated --disable-pip-version-check --no-cache-dir)
"${pip[@]}" install --no-index --only-binary=:all: --require-hashes \
    --find-links "$deps/profile/wheels" -r "$deps/profile/requirements.txt"
"${pip[@]}" check
check_report() {
    local report=$1 out code=0
    [[ ${report##*/} == job-report.json && -f $report && -r $report ]] || return 2
    out=$(mktemp -d "$device/check.XXXXXXXX") || return 2
    echo "$out"
    "$py" -B -I "$deps/commands/file_jobs/workers/schema-validator.py" \
        --target "$report" --schemas-dir "$deps/schemas" \
        --summary-out "$out/summary.json" --tool-result-out "$out/tool-result.json" || code=$?
    jq -e --arg path "$report" '.validated_count == 1 and .validations[0].path == $path
        and .validations[0].schema == "answers/spt.answer.1.json"' "$out/summary.json" >/dev/null || return 2
    jq -c '.validations[0] | {valid,errors}' "$out/summary.json" || return 2
    if [[ $code == 0 ]] && jq -e '.error_count == 0 and .validations[0].valid' "$out/summary.json" >/dev/null; then
        return 0
    fi
    return 1
}
samples="$deps/examples/validate-job-report"
check_report "$samples/valid/job-report.json"
if check_report "$samples/invalid/job-report.json"; then
    echo "Unexpected acceptance of invalid status" >&2
    exit 1
else
    test "$?" -eq 1
fi
```

Expect `valid` to be true for the first sample and false for the second.
The second error must mention `finished`. The valid example describes a
failed job. Passing the schema check confirms the shape of the report.
Check the recorded job status separately.

## Check your own report

In the same shell, call `check_report "/absolute/path/to/job-report.json"`.
Keep the exact file name. The function prints a fresh directory containing
`summary.json` and `tool-result.json`. It requires one validation against
the schema of every SPT answer and then of its `data`. The component has the one for a job without a
schema of its own, `spt.job/1`. The others come with `report-directory`. Treat every nonzero exit as a
failed check. Inspect the reported path and errors before retrying.
This exercise covers job reports only. Use the full source distribution
for other artifact types.

An environment made for `reporting` version 1 uses CPython 3.11 and cannot
take these wheels. For a replacement use a new environment and repeat both checks before
switching applications. Rolling back the component selection leaves
existing virtual environments in place.
