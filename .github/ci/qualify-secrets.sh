#!/usr/bin/env bash
# Check the scanners image's run-secrets and its exit codes offline:
# 0 clean, 10 findings, 30 not everything scanned, 20 did not scan. Planted secrets are made at run time
# and must not appear in any output. Run from the repository root as a
# non-root user on a disposable Linux x86-64 Docker host with Git and jq.
set -euo pipefail
umask 077
(( EUID != 0 )) || { echo 'Run as a non-root user: root can read the locked test folders.' >&2; exit 2; }
for command in docker git jq python3; do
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
echo "int main(void) { return 0; }" > "$packed/main.c"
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

# Each has a token after the thing that cannot be read, or none. gitleaks does not say that it stopped in the last two.
archives="$work/archives"
mkdir "$archives"
python3 -I - "$archives" "$planted/token.txt" << 'PY'
import io, sys, tarfile, zipfile
folder, token = sys.argv[1], open(sys.argv[2], "rb").read()
def packed(*files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files:
            archive.writestr(name, content)
    return bytearray(data.getvalue())
def write(name, data):
    open(f"{folder}/{name}", "wb").write(data)
member = tarfile.TarInfo("inside.txt")
member.size = len(token)
number = bytearray(member.tobuf(tarfile.GNU_FORMAT))
number[341] = 255  # A number that is none, with a right checksum.
number[148:156] = b"%06o\0 " % tarfile.calc_chksums(number)[0]
password = packed(("inside.txt", token))
password[6] |= 1  # The mark of a file with a password, in both of its places.
directory = password.index(b"PK\1\2")
password[directory + 8] |= 1
password[40:directory] = bytes(byte ^ 85 for byte in password[40:directory])  # The content can't be read without it.
write("password.zip", password)
write("number.tar", number + token.ljust(512, b"\0") + bytes(1024))
lzma = io.BytesIO()
with zipfile.ZipFile(lzma, "w", zipfile.ZIP_LZMA) as archive:  # Gitleaks can't unpack this.
    archive.writestr("inside.txt", token)
write("lzma.zip", lzma.getvalue())
tar = io.BytesIO()
with tarfile.open(fileobj=tar, mode="w:gz") as archive:
    archive.addfile(member, io.BytesIO(token))
write("tar-gz.zip", tar.getvalue())
write("good.zip", packed(("inside.txt", token)))
write("nested.zip", packed(("broken.zip", b"PK\3\4" + b"\1" * 400)))
write("cut.zip", packed(("noise.bin", bytes(range(256)) * 40), ("inside.txt", token))[:120])
PY
# The same archives, but only in the history, and a file that tells git to show no differences.
history="$work/history"
mkdir "$history"
cp "$archives"/{password,nested,cut,lzma}.zip "$history/"
cp "$clean/src/main.c" "$history/"
printf '* -diff\n' > "$history/.gitattributes"
fixture_git "$history" init -q
fixture_git "$history" add -A
fixture_git "$history" commit -qm 'Add the archives'
fixture_git "$history" rm -q '*.zip'
fixture_git "$history" commit -qm 'Remove the archives'
# A download that was cut off, with a good file: nothing else makes this result unclean.
alone="$work/alone"
mkdir "$alone"
cp "$archives/cut.zip" "$clean/src/main.c" "$alone/"
# Brotli has no mark, and git takes a zlib file without a zero byte for text. Both files are damaged.
rare="$work/rare"
mkdir "$rare"
python3 -I - "$rare" << 'PY'
import sys, zipfile
with zipfile.ZipFile(f"{sys.argv[1]}/all.zip", "w") as archive:
    archive.writestr("app.tar.br", b"\x8b\x01\x80\xc1")
open(f"{sys.argv[1]}/log.zz", "wb").write(b"\x78\x9c\x01\xc1")
PY
cp "$clean/src/main.c" "$rare/"
fixture_git "$rare" init -q
fixture_git "$rare" add -A
fixture_git "$rare" commit -qm 'Add the archives'
fixture_git "$rare" rm -q all.zip log.zz
fixture_git "$rare" commit -qm 'Remove the archives'
# Archives of a kind that gitleaks never opens. One is in a zip file, and one only in the history.
closed="$work/closed"
mkdir "$closed"
python3 -I - "$closed" << 'PY'
import sys, tarfile, zipfile
with zipfile.ZipFile(f"{sys.argv[1]}/lib.jar", "w") as archive:
    archive.writestr("a.txt", "x")
with zipfile.ZipFile(f"{sys.argv[1]}/all.zip", "w") as archive:
    archive.write(f"{sys.argv[1]}/lib.jar", "tool.whl")
with tarfile.open(f"{sys.argv[1]}/old.tgz", "w:gz") as archive:
    archive.add(f"{sys.argv[1]}/lib.jar", "lib.jar")
PY
cp "$clean/src/main.c" "$closed/"
fixture_git "$closed" init -q
fixture_git "$closed" add -A
fixture_git "$closed" commit -qm 'Add the archives'
fixture_git "$closed" rm -q old.tgz
fixture_git "$closed" commit -qm 'Remove one'
# Policies that leave out some of them, and all.
policy() {
    printf '[extend]\npath = "/usr/local/share/spt/secrets/gitleaks.toml"\n[[allowlists]]\npaths = ["^(%s)\\\\.zip"]\n' "$1"
}
policy 'password|nested|cut' > "$work/some.toml"
policy 'password|nested|cut|lzma' > "$work/all.toml"
printf '# Checked by hand\n%s\n' password.zip 'n*.zip' cut.zip > "$work/some.list"
{ cat "$work/some.list"; echo lzma.zip; } > "$work/all.list"
hidden="$work/hidden"
cp -R "$findings" "$hidden"
printf '* -diff\n' | tee "$hidden/.gitattributes" > "$hidden/.git/info/attributes"
fixture_git "$hidden" config log.showRoot false
fixture_git "$hidden" config color.diff always
fixture_git "$hidden" config diff.default.binary true

# ── Runs ───────────────────────────────────────────────────────────────────
# run CASE EXPECTED_EXIT TARGET JQ_FILTER. TARGET "-" mounts nothing. OPTIONS has more for docker.
OPTIONS=()
run() {
    local name=$1 expected=$2 target=$3 filter=$4 out="$work/out/$1" rc=0 mount=()
    current=$name
    mkdir -p "$out"
    [[ $target == - ]] || mount=(-v "$target:/workspace:ro")
    docker run --rm --pull=never --network=none --user "$(id -u):$(id -g)" \
        --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges \
        -e JOB_ID="secrets-ci-$name" "${mount[@]}" "${OPTIONS[@]}" -v "$out:/artifacts" "$image" run-secrets \
        > "$work/out/$name.answer" 2> "$work/out/$name.console" || rc=$?
    [[ -s $out/job-report.json ]] || fail "$name: exit $rc and no job-report.json"
    local report="$work/out/$name.facts"
    facts "$name" "$rc" spt.secret-scan/1 "$work/out/$name.answer" "$out/job-report.json" > "$report" || fail "$name: exit $rc"
    if [[ $rc != "$expected" ]] || ! jq -e --arg job "secrets-ci-$name" --arg pin "$pin" '
            .job.tool == "secrets" and .job.id == $job and .tools_requested == "gitleaks"
            and (if .gitleaks_version then (.gitleaks_version | ltrimstr("v")) == $pin else true end)
        ' "$report" > /dev/null; then
        jq . "$report" >&2
        fail "$name: expected exit $expected with a matching job report, got exit $rc"
    fi
    if ! jq -e "$filter" "$report" > /dev/null; then
        jq . "$report" >&2
        fail "$name: the job report does not match: $filter"
    fi
    echo "PASS $name: exit $rc, $(jq -r '.reason // "scanned"' "$report")"
}

# missing CASE TOOL LINE...: the list of what was not scanned has exactly these, as "code path".
missing() {
    local list="$work/out/$1/results/$2/not-scanned.jsonl" name=$1
    shift 2
    diff <(printf '%s\n' "$@" | sort) <(jq -r '"\(.code) \(.path)"' "$list" | sort) || fail "$name: the list of what was not scanned is wrong"
    echo "PASS $name: names what it did not scan"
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
grep -rlF -f "$planted/values" "$work/out/findings" "$work/out/findings."{console,answer} || leak=$?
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

run packed 30 "$packed" "$ran"' and .finding_count == 0'
missing packed secrets 'ARCHIVE_NOT_READ code.tar.gz!app.tar.gz.sig'
run archives 10 "$archives" "$ran"' and .finding_count == 2 and .not_scanned_count == 6'
missing archives secrets 'ARCHIVE_NOT_READ number.tar' 'ARCHIVE_NOT_READ lzma.zip' 'ARCHIVE_NOT_READ password.zip' 'ARCHIVE_NOT_READ nested.zip' 'ARCHIVE_NOT_READ nested.zip!broken.zip' 'ARCHIVE_NOT_READ cut.zip'
jq -e 'map(.File) | sort == ["good.zip!inside.txt", "tar-gz.zip!inside.txt"]' "$work/out/archives/results/secrets/raw/gitleaks.json" > /dev/null \
    || fail "archives: the tokens in the good archives are not found"
run alone 30 "$alone" "$ran"' and .finding_count == 0 and .not_scanned_count == 1'
missing alone secrets 'ARCHIVE_NOT_READ cut.zip'
run rare 30 "$rare" "$ran"' and .finding_count == 0'
missing rare secrets 'ARCHIVE_NOT_CHECKED all.zip!app.tar.br' 'ARCHIVE_NOT_READ log.zz'
run closed 0 "$closed" "$ran"' and .finding_count == 0 and [.gaps[].code] == ["NOT_OPENED"]'
missing closed secrets 'NOT_OPENED lib.jar' 'NOT_OPENED all.zip!tool.whl' 'NOT_OPENED old.tgz'
mkdir "$work/inside"
python3 -I tests/containers/archives_inside.py "$work/inside"
run inside 0 "$work/inside" '.gitleaks_dir_state == "ran" and [.gaps[].code] == ["NOT_OPENED"]'
missing inside secrets 'NOT_OPENED disk.iso' 'NOT_OPENED tools.zip!disk.iso' 'NOT_OPENED tools.zip!lib/bad.jar' 'NOT_OPENED tools.zip!lib/good.jar' 'NOT_OPENED tools.zip!tool.whl'
run history 30 "$history" "$ran"' and .finding_count == 0 and .not_scanned_count == 5'
missing history secrets 'ARCHIVE_NOT_READ password.zip' 'ARCHIVE_NOT_READ nested.zip' 'ARCHIVE_NOT_READ nested.zip!broken.zip' 'ARCHIVE_NOT_READ cut.zip' 'ARCHIVE_NOT_READ lzma.zip'
OPTIONS=(-v "$work/some.toml:/policy.toml:ro" -e SECRETS_CONFIG=/policy.toml)
run some-skipped 30 "$history" "$ran"' and .not_scanned_count == 1'
missing some-skipped secrets 'ARCHIVE_NOT_READ lzma.zip'
OPTIONS=(-v "$work/all.toml:/policy.toml:ro" -e SECRETS_CONFIG=/policy.toml)
run all-skipped 0 "$history" "$ran"
# The user's list, for the same folder.
OPTIONS=(-v "$work/some.list:/list:ro" -e SCAN_EXCLUDE_FILE=/list)
run some-left-out 30 "$history" "$ran"' and .not_scanned_count == 4'
missing some-left-out secrets 'ARCHIVE_NOT_READ lzma.zip' 'LEFT_OUT password.zip' 'LEFT_OUT nested.zip' 'LEFT_OUT cut.zip'
OPTIONS=(-v "$work/all.list:/list:ro" -e SCAN_EXCLUDE_FILE=/list)
run all-left-out 0 "$history" "$ran"' and [.gaps[].code] == ["LEFT_OUT"] and .not_scanned_count == 4'
OPTIONS=()
run hidden 10 "$hidden" '.gitleaks_git_findings == 1'
run skipped-archive 0 "$skipped_archive" '.gitleaks_state == "ran"'

skipped='.gitleaks_dir_state == "skipped" and .gitleaks_git_state == "skipped" and (has("finding_count") | not)'
run empty 20 "$empty" "$skipped"' and (.reason | test("target folder is empty"))'
run nothing-mounted 20 - "$skipped"' and (.reason | test("nothing is mounted at /workspace"))'
run locked 20 "$locked" "$skipped"' and (.reason | test("not readable"))'
run hollow 20 "$hollow" '.gitleaks_state == "error" and .gitleaks_dir_bytes == 0
    and (.reason | test("found nothing to scan"))'
run partial 30 "$partial" "$ran"' and .unreadable_paths == 1 and .finding_count == 0'
missing partial secrets 'NOT_READABLE private.txt'
mkdir "$work/out/screen-partial"
see screen-partial 30 'NO SECRETS FOUND IN WHAT WAS SCANNED' 'Not scanned 1' 'private.txt' -- \
    -v "$partial:/workspace:ro" -v "$work/out/screen-partial:/artifacts" "$image" run-secrets
run corrupt 20 "$corrupt" '.gitleaks_git_state == "error"
    and (.reason | test("gitleaks git reported an error"))'
python3.12 -I tests/one_reader.py "$work/out"
echo "All secrets checks passed"
