#!/usr/bin/env bash
# Check the scanners image's run-secrets and its exit codes offline:
# 0 clean, 10 findings, 20 did not scan. Planted secrets are made at run time
# and must not appear in any output. Run from the repository root as a
# non-root user on a disposable Linux x86-64 Docker host with Git and jq.
set -euo pipefail
umask 077
(( EUID != 0 )) || { echo 'Run as a non-root user: root can read the locked test folders.' >&2; exit 2; }
for command in docker git jq; do
    command -v "$command" > /dev/null || { echo "$command is required" >&2; exit 2; }
done

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/spt-secrets.XXXXXXXX")
image=${SCANNERS_IMAGE:?Run .github/ci/qualify-scanners.sh, which builds the image and sets this.}
cleanup() {
    chmod -R u+rwX -- "$work" 2> /dev/null || true
    rm -rf -- "$work"
}
trap cleanup EXIT
echo "Work folder: $work"

# A failure in a case prints the end of its console, log and raw report, as the
# trap then removes them. The planted values are throwaway, so printing is safe.
current=
show() {
    local file
    for file in "$work/out/$1.console" "$work/out/$1/logs/secrets.log" \
                "$work/out/$1/results/secrets/raw/gitleaks.json"; do
        [[ -f $file ]] || continue
        echo "── $file (last 40 lines)" >&2
        tail -n 40 -- "$file" >&2
    done
}
fail() {
    [[ -z $current ]] || show "$current"
    echo "FAIL: $*" >&2
    exit 1
}

# ── Image ──────────────────────────────────────────────────────────────────
pin=$(sed -nE 's/^ARG GITLEAKS_VERSION=([0-9.]+)$/\1/p' images/scanners/Dockerfile)
[[ -n $pin ]] || fail "no GITLEAKS_VERSION in images/scanners/Dockerfile"
# Gitleaks is the only scanner. TruffleHog was removed: fail if it comes back.
found=$(docker run --rm --pull=never --network=none --entrypoint /bin/sh "$image" \
    -c 'command -v gitleaks; command -v trufflehog || echo "no trufflehog"')
[[ $found == $'/usr/local/bin/gitleaks\nno trufflehog' ]] || fail "unexpected secret scanners in the image: $found"
echo "PASS image: gitleaks is installed and trufflehog is not"

# ── Fixtures ───────────────────────────────────────────────────────────────
# The image's git reads these checkouts, so keep the formats it knows even when
# the host's git defaults to newer ones. Older git ignores the two settings.
fixture_git() {
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_DEFAULT_HASH=sha1 GIT_DEFAULT_REF_FORMAT=files \
        git -C "$1" -c user.name=spt-ci \
        -c user.email=spt-ci@example.invalid -c commit.gpgsign=false "${@:2}"
}
random() {
    local text
    text=$(head -c 4096 /dev/urandom | LC_ALL=C tr -dc "$2")
    printf '%s' "${text:0:$1}"
}

clean="$work/clean"
mkdir -p "$clean/src"
printf '# Sample\n\nA small project with no secrets.\n' > "$clean/README.md"
printf 'int main(void) { return 0; }\n' > "$clean/src/main.c"
fixture_git "$clean" init -q
fixture_git "$clean" add -A
fixture_git "$clean" commit -qm 'Add the sample'
printf 'int helper(void) { return 1; }\n' > "$clean/src/helper.c"
fixture_git "$clean" add -A
fixture_git "$clean" commit -qm 'Add a helper'

# A private key in a commit that a later commit deletes (history only), and a
# token in an untracked file (folder only). The markers are built from pieces
# so that this script does not match the repository's own secret scan.
planted="$work/planted"
findings="$work/findings"
mkdir -p "$planted" "$findings/src" "$findings/config" "$findings/notes"
dash=-----
key_lines=()
for _ in 1 2 3 4 5 6; do
    key_lines+=("$(random 64 'A-Za-z0-9+/')")
done
token=$(random 36 'A-Za-z0-9')
{
    printf '%sBEGIN RSA PRIVATE %s%s\n' "$dash" KEY "$dash"
    printf '%s\n' "${key_lines[@]}"
    printf '%sEND RSA PRIVATE %s%s\n' "$dash" KEY "$dash"
} > "$findings/config/deploy.key"
printf 'int main(void) { return 0; }\n' > "$findings/src/main.c"
fixture_git "$findings" init -q
fixture_git "$findings" add -A
fixture_git "$findings" commit -qm 'Add the sample and a deploy key'
fixture_git "$findings" rm -q config/deploy.key
fixture_git "$findings" commit -qm 'Remove the deploy key'
printf 'token: ghp_%s\n' "$token" > "$findings/notes/token.txt"
# Search for each planted value, one line each. Prove the search finds them.
printf '%s\n' "${key_lines[@]}" "$token" > "$planted/values"
printf 'ghp_%s\n' "$token" > "$planted/token.txt"
fixture_git "$findings" show HEAD~1:config/deploy.key > "$planted/deploy.key"
[[ $(grep -cF -f "$planted/values" "$planted/deploy.key" "$planted/token.txt" | awk -F: '{n += $2} END {print n}') == 7 ]] \
    || fail "the leak search does not find the planted values"

# Gitleaks takes these names for archives. It cannot read some, and skips others without a word.
misnamed="$work/misnamed"
mkdir -p "$misnamed/src app" "$misnamed/node_modules/x"
names=("src app/main.browser.ts" log.gz.txt notes.zip.txt old.tar.md page.7z.html text.zst text.zip notes.zip.txt.gz)
for name in "${names[@]}" node_modules/x/x.browser.js; do cp "$planted/token.txt" "$misnamed/$name"; done
gzip -c "$planted/token.txt" > "$misnamed/notes.zip.txt.gz"
tar -C "$planted" -czf "$misnamed/real.tar.gz" token.txt
# In an archive, gitleaks skips the token that comes after such a name.
packed="$work/packed"
mkdir "$packed"
printf '\211\0\1' > "$work/app.tar.gz.sig"
tar -czf "$packed/code.tar.gz" -C "$work" app.tar.gz.sig -C "$planted" token.txt
# gitleaks does not open an archive in a folder that its policy skips.
skipped_archive="$work/skipped-archive"
mkdir -p "$skipped_archive/node_modules/x"
echo x > "$skipped_archive/main.c"
cp "$packed/code.tar.gz" "$skipped_archive/node_modules/x/"

empty="$work/empty"
mkdir "$empty"
hollow="$work/hollow"
mkdir -p "$hollow/sub"
: > "$hollow/empty.txt"
locked="$work/locked"
mkdir "$locked"
printf 'x\n' > "$locked/file.txt"
chmod 000 "$locked"
partial="$work/partial"
mkdir "$partial"
printf 'int main(void) { return 0; }\n' > "$partial/main.c"
printf 'hidden\n' > "$partial/private.txt"
chmod 000 "$partial/private.txt"
# A checkout whose history lacks one object. Git fails part way through the
# history scan, and gitleaks itself may still exit 0.
corrupt="$work/corrupt"
mkdir "$corrupt"
printf 'int a(void) { return 0; }\n' > "$corrupt/a.c"
fixture_git "$corrupt" init -q
fixture_git "$corrupt" add -A
fixture_git "$corrupt" commit -qm 'Add a'
printf 'int b(void) { return 1; }\n' > "$corrupt/b.c"
fixture_git "$corrupt" add -A
fixture_git "$corrupt" commit -qm 'Add b'
blob=$(fixture_git "$corrupt" rev-parse HEAD:b.c)
rm -f -- "$corrupt/.git/objects/${blob:0:2}/${blob:2}"

# ── Runs ───────────────────────────────────────────────────────────────────
# run CASE EXPECTED_EXIT TARGET JQ_FILTER. TARGET "-" mounts nothing.
run() {
    local name=$1 expected=$2 target=$3 filter=$4 out="$work/out/$1" rc=0 mount=()
    current=$name
    mkdir -p "$out"
    [[ $target == - ]] || mount=(-v "$target:/workspace:ro")
    docker run --rm --pull=never --network=none --user "$(id -u):$(id -g)" \
        --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges \
        -e JOB_ID="secrets-ci-$name" "${mount[@]}" -v "$out:/artifacts" "$image" run-secrets \
        > "$work/out/$name.console" 2>&1 || rc=$?
    local report="$out/job-report.json"
    if [[ ! -s $report ]]; then
        fail "$name: exit $rc and no job-report.json"
    fi
    if [[ $rc != "$expected" ]] || ! jq -e --arg job "secrets-ci-$name" --argjson rc "$rc" --arg pin "$pin" '
            .schema_version and .timestamp and .tool == "secrets" and .job_id == $job
            and .exit_code == $rc and .tools_requested == "gitleaks"
            and (.status == {"0": "success", "10": "failure", "20": "error"}[$rc | tostring])
            and ((.reason // "") != "") == ($rc == 20)
            and (if .gitleaks_version then (.gitleaks_version | ltrimstr("v")) == $pin else true end)
        ' "$report" > /dev/null; then
        jq . "$report" >&2
        fail "$name: expected exit $expected with a matching job report, got exit $rc"
    fi
    if ! jq -e "$filter" "$report" > /dev/null; then
        jq . "$report" >&2
        fail "$name: the job report does not match: $filter"
    fi
    echo "PASS $name: exit $rc, $(jq -r '.status + (if .reason then ": " + .reason else "" end)' "$report")"
}

ran='.gitleaks_state == "ran" and .gitleaks_dir_state == "ran" and .gitleaks_version != null'
run clean 0 "$clean" "$ran"' and .gitleaks_git_state == "ran" and .finding_count == 0
    and .gitleaks_dir_findings == 0 and .gitleaks_git_findings == 0
    and .gitleaks_dir_bytes > 0 and .gitleaks_git_bytes > 0'
[[ $(jq length "$work/out/clean/results/secrets/raw/gitleaks.json") == 0 ]] || fail "clean: the raw report is not empty"

run findings 10 "$findings" "$ran"' and .gitleaks_git_state == "ran"
    and .gitleaks_dir_findings == 1 and .gitleaks_git_findings == 1 and .finding_count == 2
    and .gitleaks_dir_bytes > 0 and .gitleaks_git_bytes > 0'
# grep exits 0 on a match and 1 on none. Anything else means it could not search.
leak=0
grep -rlF -f "$planted/values" "$work/out/findings" "$work/out/findings.console" || leak=$?
(( leak != 0 )) || fail "findings: a planted secret value is in the files listed above"
(( leak == 1 )) || fail "findings: the leak search failed with grep exit $leak"
echo "PASS findings: no planted value in the console, log, job report or raw report"
jq -e '
    length == 2
    and any(.[]; .RuleID == "github-pat" and .File == "notes/token.txt" and .Commit == "")
    and any(.[]; .RuleID == "private-key" and .File == "config/deploy.key" and .Commit != "")
    and all(.[]; .Secret == "REDACTED" and .Match == "REDACTED" and .Message == "")
' "$work/out/findings/results/secrets/raw/gitleaks.json" > /dev/null \
    || fail "findings: the raw report does not list the two planted secrets, redacted"
echo "PASS findings: the raw report lists the token in the folder and the key in the history"

mkdir "$work/out/screen"
see screen 10 'SECRET SCANNER' 'Search the git history 2 commits' '1 POSSIBLE SECRET IN YOUR FILES more in older commits, in 1 file' \
    'GitHub token notes/token.txt:1' 'Private key config/deploy.key in 1 commit' "Results $work/out/screen" -- \
    -v "$findings:/workspace:ro" -v "$work/out/screen:/artifacts" "$image" run-secrets

run misnamed 10 "$misnamed" "$ran"' and .finding_count == 9'
diff <(printf '%s\n' "${names[@]}" 'real.tar.gz!token.txt' | sort) \
    <(jq -r '.[].File' "$work/out/misnamed/results/secrets/raw/gitleaks.json" | sort) \
    || fail "misnamed: these are not the files with a planted token"

run packed 20 "$packed" '.gitleaks_state == "error" and (.reason | test("code.tar.gz!app.tar.gz.sig"))'
run skipped-archive 0 "$skipped_archive" '.gitleaks_state == "ran"'

skipped='.gitleaks_dir_state == "skipped" and .gitleaks_git_state == "skipped" and (has("finding_count") | not)'
run empty 20 "$empty" "$skipped"' and (.reason | test("target folder is empty"))'
run nothing-mounted 20 - "$skipped"' and (.reason | test("nothing is mounted at /workspace"))'
run locked 20 "$locked" "$skipped"' and (.reason | test("not readable"))'
run hollow 20 "$hollow" '.gitleaks_state == "error" and .gitleaks_dir_bytes == 0
    and (.reason | test("found nothing to scan"))'
run partial 20 "$partial" '.gitleaks_state == "error" and .unreadable_paths == 1
    and (.reason | test("could not read 1 files"))'
run corrupt 20 "$corrupt" '.gitleaks_git_state == "error"
    and (.reason | test("gitleaks git reported an error"))'
echo "All secrets checks passed"
