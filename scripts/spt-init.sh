#!/usr/bin/env bash
# Set up SPT from the files of a release page: find them, check them, unpack them, and start the setup of the pack.
# It looks next to itself, in this folder, and around the SPT source that it is in. `spt init` runs it too.
# Usage: bash spt-init.sh [OPTION...]. The options go to the setup, such as --for build. With --find it only says what is
# here: "pack FOLDER" or "files LIST", or nothing.
# It needs only Bash, coreutils, tar, sed and awk, and no network.
set -euo pipefail

if [[ ${1:-} == -h || ${1:-} == --help ]]; then
    cat << TEXT
usage: bash ${0} [OPTION...]

Sets up SPT from the files of a release page: finds them, checks them, unpacks them, and starts the setup.

Most often
  bash ${0}                 Ask what you want to do, and set it up
  bash ${0} --for build     Set up this job without a question

Options go to the setup. \`spt init --help\` lists them, and \`bash spt-pack.sh init\` takes the same.

Guide: docs/tasks/testing-pack.md in SPT's folder
Next:  Type spt in the folder of a project.
TEXT
    exit 0
fi

fail() {
    printf '\nERROR: %s\n' "$*" >&2
    exit 1
}

# The folders to look in, each one once.
places() {
    local here
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
    {
        pwd -P
        # In the source, the files are next to it, or one folder higher: some programs unpack a zip into two folders.
        if [[ ${here##*/} == scripts && -f $here/first_run.py ]]; then
            (cd "$here/.." && pwd -P && cd .. && pwd -P && cd .. && pwd -P)
        else
            echo "$here"
        fi
    } | awk '!seen[$0]++'
}

is_pack() { [[ -f $1/spt-pack.sh && -f $1/images.tsv && -f $1/SHA256SUMS ]]; }

# "pack FOLDER" for each unpacked pack, and "files LIST" for the files of a release that is not unpacked yet.
find_all() {
    local place item name
    places | while IFS= read -r place; do
        if is_pack "$place" && ! later_files "${place%/*}" "${place##*/}"; then printf 'pack %s\n' "$place"; fi
        for item in "$place"/spt-*/; do
            item=${item%/}
            if is_pack "$item" && ! later_files "$place" "${item##*/}"; then printf 'pack %s\n' "$item"; fi
        done
        # The list can be what is missing, so the parts count too.
        for item in "$place"/spt-*.sha256 "$place"/spt-*-start.tar; do
            if [[ ! -e $item ]]; then continue; fi
            name=${item##*/}
            name=${name%.sha256}
            name=${name%-start.tar}
            if ! is_pack "$place/$name" || later_files "$place" "$name"; then printf 'files %s/%s.sha256\n' "$place" "$name"; fi
        done
    done | awk '!seen[$0]++'
}

# The files that the list names, one on each line: VERSION-start.tar, VERSION-NAME.tar or VERSION-NAME.part-NNN.tar.
files_in() {
    local sum name
    while read -r sum name || [[ $sum ]]; do
        name=${name#\*}
        name=${name%$'\r'}
        # This file. It runs already.
        if [[ $name == spt-init.sh ]]; then continue; fi
        [[ $sum =~ ^[0-9a-f]{64}$ && $name =~ ^"$2"-[a-z0-9-]+(\.part-[0-9]{3})?\.tar$ ]] || return 1
        printf '%s %s\n' "$sum" "$name"
    done < "$1"
}

# What a file of the release is in the pack, such as qa-native.tar.gz.part-000, or nothing for the start file.
archive_of() {
    local name=${1#"$2"-}
    name=${name%.tar}
    if [[ $name == start ]]; then return; fi
    if [[ $name == *.part-* ]]; then echo "${name%.part-*}.tar.gz.part-${name##*.part-}"; else echo "$name.tar.gz"; fi
}

# The file without its number: the parts of one archive have the same.
whole_of() {
    local name=${1%.tar}
    echo "${name%.part-*}"
}

# Whether the pack has the file already.
in_pack() {
    local archive
    archive=$(archive_of "$2" "$3")
    [[ ! $archive || -f $1/images/$archive || -f $1/other/$archive ]]
}

# The downloaded files of this version that its unpacked folder does not have yet: more jobs, downloaded later.
later_files() {
    local item
    for item in "$1/$2"-*.tar; do
        if [[ -f $item ]] && ! in_pack "$1/$2" "${item##*/}" "$2"; then return 0; fi
    done
    return 1
}

# Check the files of a release and unpack them next to themselves. A file that was not downloaded is no fault, because
# each job needs only some, but half an archive is. Sets `pack`.
unpack() {
    local list=$1 folder version lines sum name group problems=0 total=0 number=0 free added=0 wanted=() absent=()
    local -A here=()
    folder=$(dirname "$list")
    version=$(basename "$list" .sha256)
    pack=$folder/$version
    printf 'Found the downloaded files of %s in %s\n' "$version" "$folder"
    [[ -f $list ]] || fail "$version.sha256 is missing. Copy it from the release page into $folder, then run this again."
    lines=$(files_in "$list" "$version") && [[ $lines ]] || fail "$list is not the list of a release. Copy it again, then run this again."
    if is_pack "$pack"; then added=1; fi
    while read -r sum name; do
        if [[ -f $folder/$name ]] || { [[ $added == 1 ]] && in_pack "$pack" "$name" "$version"; }; then here[$(whole_of "$name")]=1; fi
    done <<< "$lines"
    while read -r sum name; do
        group=$(whole_of "$name")
        if [[ $added == 1 ]] && in_pack "$pack" "$name" "$version"; then continue; fi
        if [[ -f $folder/$name ]]; then
            total=$((total + $(stat -L -c %s "$folder/$name")))
            wanted+=("$sum $name")
        elif [[ ${here[$group]:-} || $name == "$version-start.tar" ]]; then
            echo "  MISSING  $name"
            problems=1
        else
            absent+=("${group#"$version"-}")
        fi
    done <<< "$lines"
    [[ $problems == 0 ]] || fail "Copy what is missing from the release page into $folder, then run this again."
    if [[ ${#absent[@]} -gt 0 ]]; then
        printf 'Not downloaded: %s. The setup says if a job needs one of them.\n' "$(printf '%s\n' "${absent[@]}" | awk '!seen[$0]++' | paste -s -d , | sed 's/,/, /g')"
    fi
    [[ $added == 1 || ! -e $pack ]] || fail "$pack is there, but it is not a whole pack. Move it away, then run this again."
    [[ -w $folder ]] || fail "You cannot write in $folder. Copy the files to a folder of your own, then run this again."
    # What a run left behind that was killed.
    rm -rf -- "$folder"/.spt-unpack.??????
    # Unpacked it takes as much space as the files.
    free=$(df --output=avail -B1 "$folder" | tail -n 1)
    [[ $free -gt $total ]] ||
        fail "Unpacking needs $((total / 1000000 + 1)) MB in $folder, and $((free / 1000000)) MB are free."

    printf 'SHA-256 of %s, to compare with the last one on the release page:\n  %s\n' \
        "$version.sha256" "$(sha256sum < "$list" | cut -d' ' -f1)"
    for name in "${wanted[@]}"; do
        read -r sum name <<< "$name"
        number=$((number + 1))
        echo "Checking file $number of ${#wanted[@]}: $name"
        if [[ $(sha256sum < "$folder/$name") != "$sum  -" ]]; then
            echo "  DAMAGED  $name"
            problems=1
        fi
    done
    [[ $problems == 0 ]] || fail "Copy the damaged files again, then run this again."

    # The folder gets its name only when it is complete, so that a run that was cut off starts again.
    work=$(mktemp -d "$folder/.spt-unpack.XXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    number=0
    for name in "${wanted[@]}"; do
        number=$((number + 1))
        echo "Unpacking file $number of ${#wanted[@]}"
        tar -x --no-same-owner -C "$work" -f "$folder/${name#* }" || fail "${name#* } could not be unpacked. The reason is above."
    done
    if [[ $added == 1 ]]; then
        for name in "$work/$version"/{images,other}/*; do
            if [[ -f $name ]]; then
                group=${name#"$work/$version/"}
                mkdir -p "$pack/${group%/*}"
                mv -- "$name" "$pack/$group"
            fi
        done
        rm -rf -- "$work"
    else
        is_pack "$work/$version" || fail "The files do not contain the SPT pack $version."
        mv -T -- "$work/$version" "$pack"
        rmdir -- "$work"
    fi
    trap - EXIT
    printf 'Unpacked %s\nKeep this folder, because later jobs load their images from it. You can delete the downloaded files.\n\n' "$pack"
}

mapfile -t found < <(find_all)
if [[ ${1:-} == --find ]]; then
    if [[ ${#found[@]} -gt 0 ]]; then printf '%s\n' "${found[@]}"; fi
    exit
fi
[[ $(id -u) != 0 ]] || fail "Run this as yourself and not as root."
if [[ ${#found[@]} == 0 ]]; then
    printf 'Looked in:\n' >&2
    places | sed 's/^/  /' >&2
    fail "There are no files of an SPT release here. Put those for your jobs from the release page into one folder, and run this there."
fi
if [[ ${#found[@]} -gt 1 ]]; then
    printf 'Found more than one SPT:\n' >&2
    printf '  %s\n' "${found[@]#* }" >&2
    fail "Keep only the one that you want here, or start the setup in its own folder: bash spt-pack.sh init. To build from the source instead: scripts/spt init --build"
fi
pack=${found[0]#* }
if [[ ${found[0]} == files\ * ]]; then unpack "$pack"; else echo "Found the SPT pack $pack"; fi
exec bash "$pack/spt-pack.sh" init "$@"
