#!/usr/bin/env bash
# Disposable connected Linux x86-64 Docker runner. The receiver is offline.
set -euo pipefail
work="${RUNNER_TEMP:?}/spt-ui"
carrier=spt-frontend:qualified
browser=spt-browser:qualified
# Linux amd64 manifest of the Playwright 1.59.1 Noble image.
runtime=mcr.microsoft.com/playwright@sha256:eac9b0a5312cdab40ee8c2429df5bf19bffdccf8f3bf3c42268e173f97541645

pack() {
    local image=$1 archive=$2
    echo "Sending $image $(docker image inspect --format '{{.Id}}' "$image")"
    docker image save --output "$archive" "$image"
    python3.11 scripts/image_config_id.py < "$archive" > "$archive.config"
    stat --printf='%n %s bytes\n' "$archive"
    sha256sum "$archive" "$archive.config" > "$archive.sha256"
}

receive() {
    local image=$1 archive=$2
    sha256sum --check "$archive.sha256"
    docker image load --input "$archive"
    # Docker stores can expose different local IDs for identical content.
    local id
    id=$(docker image inspect --format '{{.Id}}' "$image")
    echo "Restored $image $id, expected config $(cat "$archive.config")"
    docker image save "$id" | python3.11 scripts/image_config_id.py | cmp - "$archive.config"
    printf '%s\n' "$id" > "$archive.local-id"
}

if [[ $1 == send ]]; then
    mkdir -m 0700 "$work"
    # COPY retains input modes. Exercise owner-only originals.
    stage="$work/stage"
    for file in requirements/frontend/package{,-lock}.json images/frontend-node-toolchain/Dockerfile \
                data-bundles/fetch/fetch-frontend-npm-cache.sh; do
        install -D -m 0600 "$file" "$stage/$file"
    done
    FRONTEND_ENGINE=docker bash "$stage/data-bundles/fetch/fetch-frontend-npm-cache.sh"
    docker build --network=none -t "$carrier" -f "$stage/images/frontend-node-toolchain/Dockerfile" "$stage"
    for input in "$stage"/requirements/frontend/package{,-lock}.json; do
        [[ $(stat -c %a "$input") == 600 ]]
    done
    pack "$carrier" "$work/node.tar"
    docker pull "$runtime"
    docker tag "$(docker image inspect --format '{{.Id}}' "$runtime")" "$browser"
    pack "$browser" "$work/browser.tar"
    exit 0
fi

[[ $1 == receive && $(docker context show) == spt-frontend-receiver ]]
images=$(docker image ls --all --quiet)
[[ -z $images ]]
receive "$carrier" "$work/node.tar"
node_id=$(<"$work/node.tar.local-id")
other=12345
if [[ $(id -u) == "$other" ]]; then other=12346; fi
docker run --rm --pull=never --network=none --read-only --cap-drop=ALL \
    --user "$other:$other" -v "$work/stage/requirements/frontend:/inputs:ro" \
    --entrypoint /bin/sh "$node_id" -ec 'test -f /inputs/package.json && test ! -r /inputs/package.json'
receiver=(python3.11 scripts/qualify_frontend.py --engine docker --output "$work/build")
"${receiver[@]}" "$node_id" | tee "$work/build-only.json"
jq -e '.status == "ok" and .result.browser.status == "unavailable"' "$work/build-only.json"

receive "$browser" "$work/browser.tar"
"${receiver[@]}" --browser "$(<"$work/browser.tar.local-id")" | tee "$work/verified.json"
jq -e '.status == "ok" and .result.browser.status == "ok" and (.result.browser.views | length == 3)' \
    "$work/verified.json"

# Remove only the copy loaded into this initially empty receiving store.
docker image rm --no-prune "$browser"
if docker image inspect "$browser" >/dev/null 2>&1; then exit 1; fi
if "${receiver[@]}" --browser "$node_id" > "$work/missing.json"; then
    echo 'An absent browser was accepted' >&2
    exit 1
fi
jq -e '.error.stage == "browser" and .error.code == "missing_browser"' "$work/missing.json"

receive "$browser" "$work/browser.tar"
"${receiver[@]}" --browser "$(<"$work/browser.tar.local-id")" > "$work/restored.json"
# Time and engine storage accounting are observations. Retain and display
# both. Compare every other field, including the image ID and executable hash.
for run in verified restored; do
    jq -ce '.result.browser | {image_id, image_bytes, seconds}' "$work/$run.json"
    jq -Se 'select(.status == "ok" and .result.browser.status == "ok"
        and (.result.browser.seconds | type == "number" and . > 0)
        and (.result.browser.image_bytes | type == "number" and . > 0))
        | del(.result.browser.seconds, .result.browser.image_bytes)' \
        "$work/$run.json" > "$work/$run.outcome"
done
diff -u "$work/verified.outcome" "$work/restored.outcome"
