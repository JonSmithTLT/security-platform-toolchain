"""Small local CLI double for checks that use the real transferred Python helpers."""

import os


def install_engine(name, tmp_path, monkeypatch):
    # Keep the two engine identities distinct from archive config digests.
    # Simulate a Podman store that resolves the imported short name only.
    executable = tmp_path / name
    executable.write_text("""#!/usr/bin/env bash
set -eu
here=${0%/*}
if [[ $1 == run ]]; then
    prefix="run --rm --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m $CALLER_FLAG $LOCAL_ID"
    if [[ $* == "$prefix version" ]]; then
        [[ -n ${READER_VERSION:-} ]]
        printf '%s\\n' "$READER_VERSION"
        exit 0
    fi
    [[ $* == "$prefix doctor" ]]
    printf '%s\\n' "$LOCAL_ID" >> "$here/doctors"
    printf '%s\\n' "$DOCTOR"
    exit 0
fi
[[ $1 == image ]]
alias="localhost/$TAG"
if [[ ${0##*/} == podman && -z ${SENDER:-} ]]; then alias="$TAG"; fi
case "$2" in
    save)
        if [[ $3 == --output ]]; then
            [[ $5 == "localhost/$TAG" ]]
            cp "$here/source.tar" "$4"
            if [[ -n ${MOVE_TAG:-} ]]; then mv "$here/$TAG" "$here/moved"; fi
        else
            expected=$LOCAL_ID
            if [[ ${0##*/} == docker ]]; then expected="sha256:$LOCAL_ID"; fi
            [[ $3 == "$expected" ]]
            cat "$here/$TAG"
        fi
        ;;
    ls)
        [[ ${0##*/} == docker && $3 == --all && $4 == --format ]]
        [[ ${LOOKUP_ERROR:-} != storage ]] || exit 1
        printf '%s-other\\n' "$alias"
        if [[ -f "$here/$TAG" ]]; then printf '%s\\n' "$alias"; fi
        ;;
    exists)
        [[ ${0##*/} == podman ]]
        [[ ${LOOKUP_ERROR:-} != storage ]] || exit 125
        [[ $3 == "$alias" && -f "$here/$TAG" ]] || exit 1
        ;;
    inspect)
        [[ ${LOOKUP_ERROR:-} != inspect ]] || exit 1
        [[ $3 == --format && $5 == "$alias" && -f "$here/$TAG" ]] || exit 1
        printf 'sha256:%s\\n' "$LOCAL_ID"
        ;;
    load)
        printf '%s\\n' "$TAG" >> "$here/loads"
        [[ $3 == --input && ! -e "$here/$TAG" ]]
        cp "$4" "$here/$TAG"
        ;;
    *) exit 2 ;;
esac
""")
    executable.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
