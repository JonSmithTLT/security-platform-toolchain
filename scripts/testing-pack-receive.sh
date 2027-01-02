#!/usr/bin/env bash
# Check, load and try an SPT pack. START-HERE.md, next to this file, is the guide.
# It needs Bash, coreutils, tar and gzip. "load" and "test" also need Docker. Nothing here uses a network.
set -euo pipefail

pack=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

usage() {
    cat <<'TEXT'
usage: bash spt-pack.sh COMMAND [OPTION...]

Brings SPT to this machine from the folder that this file is in. It uses no network.

Most often
  bash spt-pack.sh init                Ask what you want to do, and set it up
  bash spt-pack.sh upgrade             Move from an older version to this one

Commands
  init [OPTION...]     Do all of this for the jobs that you choose, try them and show how to start.
                       With --for JOB... it asks nothing. The other commands do one step each
  check [--once]       Compare every file that is here with SHA256SUMS. With --once, not if that was done before
  host                 As root: install Docker, Python, Git, jq and make where they are missing
  unpack FOLDER [ARCHIVE...]
                       Unpack the tools, the rebuild inputs and the vulnerability data, or only these archives,
                       unless they are there
  load [NAME...]       Load all images that are here, or only these, and compare them with the sender's
  test [NAME...]       Run a small job in each loaded image, without a network
  upgrade [--yes]      Move SPT on this machine to the version of this pack, and check that it works. The old
                       version stays until you remove it, and `spt-version back` brings it back
  remove [VERSION]     Remove an older version, except what is still needed. Without a version, only show which
                       versions are here

Guide: START-HERE.md in this folder
Next:  Type spt in the folder of a project.
TEXT
}

# In a terminal a person sees colors and one line with what runs now. Everywhere else it is plain text.
live=
if [[ -t 1 && ${TERM:-dumb} != dumb ]]; then live=1; fi

# paint FD CODE TEXT: the text, in this color when this output is a terminal.
paint() {
    if [[ -t $1 && ${TERM:-dumb} != dumb && ! ${NO_COLOR:-} ]]; then printf '\e[%sm%s\e[0m' "$2" "$3"; else printf '%s' "$3"; fi
}

# The line with what runs now. The next output replaces it.
now() {
    # In $(...) the terminal is not the output.
    [[ $live && -t 1 ]] || return 0
    local columns
    columns=$(stty size 2> /dev/null < /dev/tty) || columns=
    columns=${columns#* }
    if [[ ! $columns || $columns == 0 ]]; then columns=80; fi
    printf '\r\e[K%s' "${1:0:columns-1}"
}

# say STATE TEXT: one line about one file or image. The state has a color.
say() {
    local color=31
    case $1 in ok) color=32 ;; [Nn]ot*) color=2 ;; esac
    now ""
    paint 1 "$color" "$1"
    printf '%s\n' "$2"
}

# "3 of 12 (25%)", with how much is done before number 3.
count() {
    printf '%s of %s (%s%%)' "$1" "$2" "$((100 * ($1 - 1) / $2))"
}

fail() {
    now ""
    { paint 2 31 "ERROR:"; printf ' %s\n' "$*"; } >&2
    exit 1
}

# The files of one archive, in order: one .tar.gz, or its .part-NNN files. Nothing when the archive is not here.
files_of() {
    local file
    for file in "$pack/$1.tar.gz" "$pack/$1.tar.gz.part-"*; do
        if [[ -f $file ]]; then printf '%s\n' "$file"; fi
    done
}

# The bytes of these archives, one after the other. For an image, the shared ones come first: together they are one file.
stream() {
    local files archive
    for archive in "$@"; do
        mapfile -t files < <(files_of "$archive")
        # Docker can call an image loaded that lacks a layer, so an archive that can't be read must stop this.
        cat -- "${files[@]}" || return
    done
}

# What a check was about: the checksums, and the files that were here. An archive can be added later.
identity() {
    # A minimal machine has no find.
    (shopt -s globstar && cd "$pack" && { cat SHA256SUMS; stat -c '%n %F %s %Y' -- **; } | sha256sum | cut -d' ' -f1)
}

# Check, unless these same files were found intact before.
check_once() {
    [[ -f $pack/SHA256SUMS ]] || fail "SHA256SUMS is missing."
    if grep -qsxF "$(identity)" "$HOME/.config/spt/checked-packs"; then return; fi
    echo "Checking the files of the pack, about a minute"
    check
}

# An archive can stay behind as a whole. One that is here in part is an error.
check() {
    local sum file archive problems=0 strays=0 size=0 done=0 total=0 good=0
    local -A here=() missing=() known=()
    [[ -f $pack/SHA256SUMS ]] || fail "SHA256SUMS is missing."
    printf 'SHA-256 of SHA256SUMS, to compare with the one that the sender gave you:\n  %s\n' \
        "$(sha256sum < "$pack/SHA256SUMS" | cut -d' ' -f1)"
    if [[ $live ]]; then
        while read -r sum file; do
            if [[ -f $pack/$file ]]; then total=$((total + $(stat -c %s "$pack/$file"))); fi
        done < "$pack/SHA256SUMS"
    fi
    while read -r sum file; do
        [[ $sum =~ ^[0-9a-f]{64}$ && $file != /* && $file != *..* ]] || fail "SHA256SUMS has a line that is not valid."
        known[$file]=1
        archive=${file%%.tar.gz*}
        # The list of the files in this archive stays behind with it.
        [[ $file != data/FILES.sha256 ]] || archive=data/vulnerability-data
        if [[ ! -f $pack/$file ]]; then
            if [[ $archive != "$file" ]]; then
                missing[$archive]+=" $file"
            else
                say MISSING "  $file"
                problems=1
            fi
            continue
        fi
        if [[ ! -r $pack/$file ]]; then
            say "CANNOT READ" "  $file"
            problems=1
            continue
        fi
        if [[ $live ]]; then
            now "Checking, $((total ? 100 * done / total : 0))% done: $file"
            size=$(stat -c %s "$pack/$file")
            done=$((done + size))
        fi
        if [[ $(sha256sum < "$pack/$file") == "$sum  -" ]]; then
            good=$((good + 1))
            # A person needs only the files with a problem, and the total.
            [[ $live ]] || say ok "       $file"
            # That list can also be here alone, to show what the archive would bring.
            if [[ $file == *.tar.gz* ]]; then here[$archive]=1; fi
        else
            say DAMAGED "  $file"
            problems=1
        fi
    done < "$pack/SHA256SUMS"
    # A piece of an older pack would be unpacked together with the right ones.
    for file in "$pack"/*/*.tar.gz*; do
        file=${file#"$pack/"}
        if [[ -f $pack/$file && ! ${known[$file]:-} ]]; then
            say "NOT OF THIS PACK" "  $file"
            strays=1
        fi
    done
    for archive in "${!missing[@]}"; do
        if [[ ${here[$archive]:-} ]]; then
            say MISSING " ${missing[$archive]}"
            problems=1
        else
            say "not here" " $archive"
        fi
    done
    [[ $strays == 0 ]] || fail "Remove the files that are not of this pack. Then run this again."
    [[ $problems == 0 ]] || fail "Copy the files above again."
    mkdir -p "$HOME/.config/spt"
    identity >> "$HOME/.config/spt/checked-packs"
    if [[ $live ]]; then
        say ok "  Every file that is here is intact: $good files"
    else
        echo "Every file that is here is intact."
    fi
}

host() {
    [[ $(id -u) == 0 ]] || fail "Run this as root: sudo ./spt-pack.sh host"
    # shellcheck disable=SC1091
    [[ $(. /etc/os-release && echo "$PLATFORM_ID") == platform:el8 ]] || fail "These packages are for Rocky Linux 8."
    [[ $(files_of other/host-setup) ]] || fail "other/host-setup is not here."
    local work wanted=()
    command -v python3.12 > /dev/null || wanted+=(python3.12 python3.12-pip)
    command -v make > /dev/null || wanted+=(make)
    command -v git > /dev/null || wanted+=(git-core)
    command -v jq > /dev/null || wanted+=(jq)
    command -v docker > /dev/null ||
        wanted+=(docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin)
    if command -v docker > /dev/null && ! docker compose version > /dev/null 2>&1; then
        wanted+=(docker-compose-plugin)
    fi
    if [[ ${#wanted[@]} == 0 ]]; then echo "Nothing is missing."; return; fi
    work=$(mktemp -d)
    # shellcheck disable=SC2064  # The path is known now and gone later.
    trap "rm -rf -- '$work'" EXIT
    stream other/host-setup | tar -xz -C "$work"
    mkdir "$work/repos"
    printf '[spt-pack]\nname=SPT pack\nbaseurl=file://%s\ngpgcheck=1\ngpgkey=%s file://%s\n' \
        "$work/host-setup/packages" file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial "$work/host-setup/docker.asc" \
        > "$work/repos/spt.repo"
    dnf -y --setopt=reposdir="$work/repos" --setopt=cachedir="$work/cache" --setopt=install_weak_deps=False \
        install "${wanted[@]}"
    if [[ " ${wanted[*]} " == *" docker-ce "* && -d /run/systemd/system ]]; then systemctl enable --now docker; fi
    echo "Installed: ${wanted[*]}"
    echo "To use Docker without sudo: usermod -aG docker YOUR-NAME, then sign in again. That gives root rights."
}

unpack() {
    local folder=${1:-} archive name work
    [[ $folder ]] || fail "Give a folder, for example ~/spt-pack."
    shift
    [[ $# -gt 0 ]] || set -- other/tools other/rebuild data/vulnerability-data
    mkdir -p -- "$folder"
    # A folder gets its name only when it is complete, so that a run after a full disk starts it again.
    work=$(mktemp -d "$folder/.unpack.XXXXXX")
    # shellcheck disable=SC2064  # The path is known now and gone later.
    trap "rm -rf -- $(printf %q "$work")" EXIT
    for archive in "$@"; do
        name=${archive##*/}
        if [[ -e $folder/$name ]]; then
            echo "Already there, not changed: $folder/$name"
        elif [[ $(files_of "$archive") ]]; then
            stream "$archive" | tar -xz --no-same-owner -C "$work"
            # Without this, a power cut can leave empty files under a name that says complete.
            sync -f "$work/$name"
            mv -- "$work/$name" "$folder/$name"
            echo "Unpacked $folder/$name"
        else
            echo "Not here: $archive"
        fi
    done
}

# get_repository BUNDLE FOLDER: the repository, whole or not at all.
get_repository() {
    local work
    work=$(mktemp -d "$2.XXXXXX")
    git clone --quiet --branch spt-testing-pack "$1" "$work/spt"
    sync -f "$work/spt"
    mv -- "$work/spt" "$2"
    rmdir -- "$work"
}

commit_of_pack() {
    # shellcheck disable=SC2016  # The backticks are part of the text.
    sed -n 's/^SPT commit `\([0-9a-f]*\)`.*/\1/p' "$pack/CONTENTS.md"
}

# Check, get the repository, and let its setup do the rest. Until the repository is here, only Bash is needed.
init() {
    local name commit heads absent=() repository=$HOME/spt tools=$HOME/spt-pack
    local moving place
    moving="Or move to this version, which keeps the old one: bash $(printf %q "$pack/spt-pack.sh") upgrade"
    [[ $(id -u) != 0 ]] || fail "Run this as yourself and not as root."
    for name in docker git python3.12; do
        command -v "$name" > /dev/null || absent+=("$name")
    done
    if [[ ${#absent[@]} -gt 0 ]]; then
        echo "Missing on this machine: ${absent[*]}"
        # shellcheck disable=SC1091
        if [[ $(files_of other/host-setup) && $(. /etc/os-release && echo "${PLATFORM_ID:-}") == platform:el8 ]]; then
            echo "The pack can install what is missing. As root:"
            printf '  bash %q host\n  usermod -aG docker %q\n' "$pack/spt-pack.sh" "$(id -un)"
            if [[ ${WSL_DISTRO_NAME:-} ]]; then
                echo "In WSL, you are root after this in PowerShell: wsl.exe -d $WSL_DISTRO_NAME -u root"
                echo "Then run this in PowerShell and open WSL again: wsl.exe --terminate $WSL_DISTRO_NAME"
            else
                echo "Then sign out and in again."
            fi
        else
            echo "Install it with your package manager."
        fi
        fail "Install what is missing, then run this again."
    fi
    commit=$(commit_of_pack)
    [[ $commit ]] || fail "CONTENTS.md does not name the SPT commit."
    check_once
    if ! git -C "$repository" merge-base --is-ancestor "$commit" HEAD 2> /dev/null; then
        place=$(docker ps --filter label=com.docker.compose.service=source \
            --format '{{.Label "com.docker.compose.project.working_dir"}}' 2> /dev/null | sed -n '/\/\.config\/spt-mcp$/p' || true)
        place=${place%%$'\n'*}
        # With a HOME for a trial, the SPT of the real one is not to be touched.
        [[ $place != "$(realpath -m "$(getent passwd "$(id -un)" | cut -d: -f6)/.config/spt-mcp")" ]] || place=
        # Set up with another HOME. Only upgrade keeps a way back to it.
        if [[ $place && -w $place/.env && ! -e $HOME/.config/spt-mcp && ! -e $repository && " $* " != *" --work"* &&
            -f ${place%/.config/spt-mcp}/spt/mcp-servers/setup.py ]]; then
            fail "The SPT in use was set up with HOME=${place%/.config/spt-mcp}. ${moving/#Or move/Move}. To set up this version without a way back, add --work FOLDER."
        fi
        [[ ! -e $repository ]] || fail "$repository is not from this version of SPT. Move it away, then run this again. $moving"
        heads=$(git bundle list-heads "$tools/tools/spt.bundle" 2> /dev/null || true)
        if [[ -e $tools/tools && $heads != "$commit "* ]]; then
            fail "$tools is from another version of SPT. Move it away, then run this again. $moving"
        fi
        unpack "$tools" other/tools
        [[ -f $tools/tools/spt.bundle ]] || fail "other/tools is not here."
        get_repository "$tools/tools/spt.bundle" "$repository"
        echo "The repository with the guides is in $repository"
    fi
    exec python3.12 -I "$repository/scripts/spt" init --pack "$pack" "$@"
}

# An image also has the names that it had in an earlier version. Column 5 lists them.
name_now() {
    awk -F'\t' -v name="$1" 'index(" " $5 " ", " " name " ") { name = $1 } END { print name }' "$pack/images.tsv"
}

row() {
    awk -F'\t' -v name="$1" '$1 == name { print $2, $3, $4; found = 1 } END { exit !found }' "$pack/images.tsv" ||
        fail "There is no image $1. CONTENTS.md lists them."
}

need_docker() {
    docker info > /dev/null 2>&1 || fail "Docker does not answer. Start it, or ask for access to it."
}

load() {
    local names all=0 only=0 name old tag layers shared actual problem loaded=0 number=0 archive archives absent
    # spt-version loads the images under their version alone, because the old version still uses `latest`.
    if [[ ${1:-} == --version-only ]]; then only=1; shift; fi
    names=("$@")
    need_docker
    if [[ $# == 0 ]]; then
        all=1
        mapfile -t names < <(cut -f1 "$pack/images.tsv")
    else
        mapfile -t names < <(for name; do name_now "$name"; done | awk '!seen[$0]++')
    fi
    for name in "${names[@]}"; do
        number=$((number + 1))
        read -r tag layers shared <<< "$(row "$name")"
        [[ $tag ]] || exit 1
        archives=() absent=
        for archive in $shared "$name"; do
            archives+=("images/$archive")
            [[ $(files_of "images/$archive") ]] || absent+=" images/$archive"
        done
        if [[ $absent ]]; then
            absent=${absent# }
            absent="${absent// /, }$([[ $absent == "images/$name" ]] || echo ", for $name")"
            [[ $all == 1 ]] || fail "Not here: $absent. Copy it into the pack."
            say "Not here:" " $absent"
            continue
        fi
        if [[ $live ]]; then
            now "Loading $(count "$number" "${#names[@]}"): $name, up to a minute"
        else
            echo "Loading $name"
        fi
        if ! problem=$({ stream "${archives[@]}" | docker image load --quiet > /dev/null; } 2>&1); then
            fail "Docker did not load images/$name. ${problem:-It gave no reason.}"
        fi
        if [[ $problem ]]; then now ""; printf '%s\n' "$problem" >&2; fi
        actual=$(docker image inspect --format '{{range .RootFS.Layers}}{{println .}}{{end}}' "$tag" |
            sed '/^$/d' | sha256sum | cut -d' ' -f1)
        [[ $actual == "$layers" ]] || fail "$tag is not the image that the sender packed."
        [[ $only == 1 ]] || docker image tag "$tag" "${tag%:*}:latest"
        # Whoever uses an earlier name gets this image by it.
        for old in $(awk -F'\t' -v name="$name" '$1 == name { print $5 }' "$pack/images.tsv"); do
            docker image tag "$tag" "${tag%/*}/spt-$old:${tag##*:}"
            [[ $only == 1 ]] || docker image tag "$tag" "${tag%/*}/spt-$old:latest"
        done
        say ok "       $tag"
        loaded=$((loaded + 1))
    done
    [[ $loaded -gt 0 ]] || fail "No image is here."
    # The second name that `spt images --name` gave the images follows them.
    if [[ $only == 0 && -f $HOME/.config/spt/image-name.json ]] && command -v python3.12 > /dev/null; then
        python3.12 -I -B "$pack/spt-version" follow || true
    fi
}

# Each test runs as you, without a network, and in a read-only container.
try() {
    local tag=$1
    shift
    docker run --rm --pull=never --network=none --read-only --user "$(id -u):$(id -g)" --cap-drop=ALL \
        --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g "${mounts[@]}" "$tag" "$@"
}

test_image() {
    local name=$1 tag=$2 work=$3 mounts=()
    mkdir -p "$work/in" "$work/out"
    case $name in
        native-rocky8)
            printf '#include <stdio.h>\nint main(void) { puts("built"); return 0; }\n' > "$work/in/hello.c"
            mounts=(-v "$work/in:$work/in:z" -w "$work/in")
            try "$tag" build -- bash -c 'gcc hello.c -o gcc8 && /opt/rh/gcc-toolset-16/root/usr/bin/gcc hello.c -o gcc16 &&
                /opt/spt/afl/gcc8/bin/afl-gcc-fast hello.c -o fuzz && ./gcc8 && ./gcc16 && ./fuzz'
            ;;
        qa-native)
            mkdir "$work/in/seeds"
            printf 'seed' > "$work/in/seeds/one"
            mounts=(-v "$work/in:/workspace:ro,z" -v "$work/out:/artifacts:z" -e JOB_ID=pack-test)
            try "$tag" fuzz --engine afl --build-source /opt/spt/examples/qa/native/afl_target.c \
                --corpus /workspace/seeds --timeout 10
            ;;
        qa-protocol)
            mounts=(-v "$work/in:/workspace:ro,z" -v "$work/out:/artifacts:z" -e JOB_ID=pack-test)
            try "$tag" run --builtin-benign --max-cases 20 --timeout 60
            ;;
        ghidra-reader) try "$tag" doctor ;;
        search)
            try "$tag" python3 -E -s -B -c 'import commands.source_http, commands.search_http; print("The servers can start.")'
            ;;
        scanners)
            echo 'nothing secret' > "$work/in/file.txt"
            mounts=(-v "$work/in:/workspace:ro,z" -v "$work/out:/artifacts:z")
            try "$tag" run-secrets
            ;;
        frontend)
            try "$tag" bash -c 'export HOME=/tmp; echo "Node $(node --version)"; set -- /ms-playwright/chromium-*/chrome-linux*/chrome
                "$1" --headless --no-sandbox --disable-gpu --dump-dom "data:text/html,<p>drawn</p>" | grep drawn &&
                /ms-playwright/firefox-*/firefox/firefox --version'
            ;;
        tools-base | compilers) try "$tag" bash -c '. /etc/os-release && echo "$PRETTY_NAME"' ;;
        *) echo "There is no test for $name." >&2; return 1 ;;
    esac
}

run_tests() {
    local names=("$@") name tag work tested=0 failed=() number=0
    need_docker
    [[ $(id -u) != 0 ]] || fail "Run the tests as yourself, not as root."
    if [[ $# == 0 ]]; then
        mapfile -t names < <(cut -f1 "$pack/images.tsv")
    else
        mapfile -t names < <(for name; do name_now "$name"; done | awk '!seen[$0]++')
    fi
    work=$(mktemp -d "$HOME/spt-pack-test.XXXXXX")
    for name in "${names[@]}"; do
        number=$((number + 1))
        read -r tag _ <<< "$(row "$name")"
        [[ $tag ]] || exit 1
        if ! docker image inspect "$tag" > /dev/null 2>&1; then
            [[ $# == 0 ]] || fail "$tag is not loaded."
            say "not loaded" "  $name"
            continue
        fi
        tested=$((tested + 1))
        now "Trying $(count "$number" "${#names[@]}"): $name"
        if (test_image "$name" "$tag" "$work/$name") > "$work/$name.log" 2>&1; then
            say ok "          $name"
        else
            say FAILED "      $name, see $work/$name.log"
            failed+=("$name")
        fi
    done
    [[ ${#failed[@]} == 0 ]] || fail "These images did not work: ${failed[*]}"
    rm -rf -- "$work"
    [[ $tested -gt 0 ]] || fail "No image is loaded. Run load first."
}

# What spt-version needs before it changes anything: a folder with the repository and the tools of this pack.
prepare() {
    local folder=$1
    shift
    unpack "$folder/spt-pack" "$@"
    if [[ ! -e $folder/spt ]]; then get_repository "$folder/spt-pack/tools/spt.bundle" "$folder/spt"; fi
    # Where the bundle will be after the move.
    git -C "$folder/spt" remote set-url origin "$HOME/spt-pack/tools/spt.bundle"
}

# The other versions on this machine are the work of one program, which later lives outside all of them.
versions() {
    need_docker
    command -v python3.12 > /dev/null || fail "python3.12 is not here. This installs it, as root: bash $(printf %q "$pack/spt-pack.sh") host"
    exec python3.12 -I "$pack/spt-version" "$1" --pack "$pack" "${@:2}"
}

command=${1:-}
[[ $# == 0 ]] || shift
case $command in
    init) init "$@" ;;
    check) if [[ ${1:-} == --once ]]; then check_once; else check; fi ;;
    host) host ;;
    unpack) unpack "$@" ;;
    load) load "$@" ;;
    test) run_tests "$@" ;;
    prepare) prepare "$@" ;;
    upgrade) check_once; versions upgrade "$@" ;;
    remove) versions remove "$@" ;;
    -h | --help | help) usage ;;
    "") usage; exit 2 ;;
    *)
        right=init
        for name in init check host unpack load test upgrade remove; do
            [[ ${name:0:2} != "${command:0:2}" ]] || { right=$name; break; }
        done
        case $command in setup | install | start) right=init ;; update) right=upgrade ;; verify) right=check ;; esac
        [[ $right != unpack ]] || right="unpack FOLDER"
        usage >&2
        printf '\nThere is no command %s. This works: bash spt-pack.sh %s\n' "$command" "$right" >&2
        exit 2
        ;;
esac
