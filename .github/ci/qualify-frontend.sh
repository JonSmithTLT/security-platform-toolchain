#!/usr/bin/env bash
# Disposable Linux x86-64 Docker runner. Only the sender needs network access.
set -euo pipefail
umask 077
work="${RUNNER_TEMP:?}/spt-ui"
carrier=localhost/spt-frontend-build:1
browser=localhost/spt-frontend-browser:1

pack() {
    local name=$1
    shift
    python3.12 -B -E -s scripts/frontend_component.py pack "$name" --engine docker --version 1 \
        --delivery "$work/$name" "$@" | tee "$work/$name.json"
    jq -e --arg name "$name" '(.components | keys) == [$name]
        and (.components[$name].files["image.tar"].parts | length > 0)
        and ($name == "frontend-build" or (.components[$name].files["image.tar"].parts | length > 1))' \
        "$work/$name/catalog.json"
}

if [[ $1 == send ]]; then
    mkdir -m 0700 "$work"
    # COPY retains input modes. Exercise owner-only originals.
    stage="$work/stage"
    for file in requirements/frontend/package{,-lock}.json images/frontend-node-toolchain/Dockerfile \
                images/frontend-browser/{Dockerfile.rocky8,check.cjs} \
                data-bundles/fetch/fetch-frontend-npm-cache.sh; do
        install -D -m 0600 "$file" "$stage/$file"
    done
    FRONTEND_ENGINE=docker bash "$stage/data-bundles/fetch/fetch-frontend-npm-cache.sh"
    docker build -t "$carrier" -f "$stage/images/frontend-node-toolchain/Dockerfile" "$stage"
    for input in "$stage"/requirements/frontend/package{,-lock}.json; do
        [[ $(stat -c %a "$input") == 600 ]]
    done
    pack frontend-build
    # The build starts Chromium and Firefox once each. The receiver starts both
    # again and checks the saved UI with Chromium.
    docker build -t "$browser" -f "$stage/images/frontend-browser/Dockerfile.rocky8" "$stage"
    pack frontend-browser --build-version 1
    # The image pages use the public names. Run their first command as it is written.
    docker tag "$carrier" registry.internal/security-platform/spt-frontend-node-toolchain:latest
    docker tag "$browser" registry.internal/security-platform/spt-frontend-browser:latest
    python3.12 scripts/check_docs.py --run frontend-node-toolchain
    python3.12 scripts/check_docs.py --run frontend-browser
    bash .github/ci/check-react-app.sh "$carrier" "$browser"
    exit 0
fi

[[ $1 == receive && $(docker context show) == spt-frontend-receiver ]]
images=$(docker image ls --all --quiet)
[[ -z $images ]]

# The sender receipts simulate an independent channel on this disposable host.
initial="$work/frontend-build"
addon="$work/frontend-browser"
state="$work/state"
launcher=$(jq -er '.result.launcher_sha256' "$initial.json")
node_sha=$(jq -er '.result.sha256' "$initial.json")
browser_sha=$(jq -er '.result.sha256' "$addon.json")
install -m 0600 "$initial/spt" "$work/spt"
printf '%s  %s\n' "$launcher" "$work/spt" | sha256sum --check -
spt=(python3.12 -I "$work/spt")

change() {
    local label=$1 changes=$2 plan
    shift 2
    "${spt[@]}" "$@" --root "$state" --json | tee "$work/$label.plan"
    plan=$(jq -er --argjson expected "$changes" 'select(.result.kind == "plan"
        and .result.changes == $expected) | .result.plan_sha256' "$work/$label.plan")
    "${spt[@]}" "$@" --root "$state" --apply "$plan" --json | tee "$work/$label.json"
}

reject() {
    local code=$1
    shift
    if "$@" > "$work/$code.json"; then
        echo "Expected rejection $code" >&2
        exit 1
    fi
    jq -e --arg code "$code" '.status == "error" and .result == null and .error.code == $code' "$work/$code.json"
}

# Exercise the static instructions printed by the digest-checked launcher.
# No Markdown from the transfer or component directories is executed.
run_guide() {
    local label=$1 block=$2
    "${spt[@]}" tasks --guide frontend --root "$state" > "$work/$label.md"
    awk -v wanted="$block" '
        /^```bash$/ { n++; keep = n == 1 || n == wanted; next }
        /^```$/ { keep = 0; next }
        keep
        END { if (n != 3 || keep) exit 1 }
    ' "$work/$label.md" > "$work/$label.sh"
    (
        cd "$work"
        printf '%s\n' "$work/spt" "$state" docker "${3:-}" | bash "$work/$label.sh"
    ) | tee "$work/$label.log"
}

check_loaded() {
    local component=$1 receipt=$2
    jq -es '.[1].result.loaded and .[0].result.config_id == .[1].result.config_id' \
        "$work/$component.json" "$receipt"
}

change installed '{"frontend-build":[null,1]}' init "$initial" --sha256 "$node_sha" --select frontend-build
# Recycle only the verified first delivery's temporary parts on this runner.
rm -- "$initial/parts/frontend-build/"* "$initial/catalog.json"
run_guide build 2
saved=$(sed -n 's/^Visit directory    //p' "$work/build.log")
[[ $saved == "$HOME"/spt-ui.???????? ]]
check_loaded frontend-build "$saved/node-image.json"
node_id=$(jq -er '.result.image_id' "$saved/node-image.json")
other=12345
if [[ $(id -u) == "$other" ]]; then other=12346; fi
docker run --rm --pull=never --network=none --read-only --cap-drop=ALL \
    --user "$other:$other" -v "$work/stage/requirements/frontend:/inputs:ro" \
    --entrypoint /bin/sh "$node_id" -ec 'test -f /inputs/package.json && test ! -r /inputs/package.json'
jq -e --argjson uid "$(id -u)" --argjson gid "$(id -g)" '.status == "ok" and .result.uid == $uid
    and .result.gid == $gid and .result.build.tests == 2 and .result.browser.status == "unavailable"' \
    "$saved/build-only.json"
sha256sum "$saved/build/build.json" > "$work/build.sha256"

# The update receives no build catalog or parts, and uses the retained launcher.
request=(--root "$state" --select frontend-browser --json)
reject WRONG_CATALOG "${spt[@]}" update "$addon" --sha256 "$(printf '%064d' 0)" "${request[@]}"
# Keep every part name and the original catalog. Truncate large parts only in a disposable copy.
damaged="$work/damaged"
mkdir -p "$damaged/parts/frontend-browser"
cp "$addon/catalog.json" "$damaged/"
for part in "$addon/parts/frontend-browser/"*; do
    head -c 1048576 "$part" > "$damaged/parts/frontend-browser/${part##*/}"
done
reject DAMAGED_PART "${spt[@]}" update "$damaged" --sha256 "$browser_sha" "${request[@]}"
"${spt[@]}" status --root "$state" --json > "$work/unchanged.json"
jq -es '.[0] == .[1]' "$work/installed.json" "$work/unchanged.json"
if docker image inspect "$browser" >/dev/null 2>&1; then exit 1; fi

update=('{"frontend-browser":[null,1]}' update "$addon" --sha256 "$browser_sha" --select frontend-browser)
change added "${update[@]}"
jq -es '.[0].result.active["frontend-build"] == .[1].result.active["frontend-build"]' \
    "$work/installed.json" "$work/added.json"
run_guide browser 3 "$saved"
visit=$(sed -n 's/^Visit directory    //p' "$work/browser.log")
[[ $visit == "$HOME"/spt-ui.???????? && $visit != "$saved" ]]
check_loaded frontend-browser "$visit/browser-image.json"
browser_id=$(jq -er '.result.image_id' "$visit/browser-image.json")
cp "$visit/verified.json" "$work/verified.json"
# Start Chromium and Firefox with the runner's ID and a read-only container. The saved build has the Playwright package.
docker run --rm --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --tmpfs /tmp:rw,nosuid,nodev --shm-size=256m --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$saved/build/proof:/proof:ro" -v "$PWD/images/frontend-browser/check.cjs:/check.cjs:ro" \
    --workdir /proof --entrypoint node "$browser_id" /check.cjs | tee "$work/browsers.log"
grep -q '^firefox .* ok$' "$work/browsers.log"
jq -es '.[0].result.build == .[1].result.build and .[1].result.browser.status == "ok"
    and (.[1].result.browser.views | length == 3)' "$saved/build-only.json" "$work/verified.json"

node_dir=$(jq -er '.result.active["frontend-build"].path' "$work/installed.json")
load=(python3.12 -B -E -s "$node_dir/scripts/frontend_component.py" load
      --engine docker --launcher "$work/spt" --root "$state")
receiver=(python3.12 -B -E -s "$node_dir/scripts/qualify_frontend.py" --engine docker --output "$saved/build")
change reverted '{"frontend-browser":[1,null]}' rollback
jq -es '.[0].result.active == .[1].result.active' "$work/installed.json" "$work/reverted.json"
reject INACTIVE_COMPONENT "${load[@]}" frontend-browser
# Setup rollback leaves the engine alone. Remove only the browser just loaded
# into this initially empty receiver, after matching its local image ID.
local_id=$(docker image inspect --format '{{.Id}}' "$browser")
[[ ${local_id#sha256:} == "$browser_id" ]]
docker image rm --no-prune "$browser"
if docker image inspect "$browser" >/dev/null 2>&1; then exit 1; fi
if "${receiver[@]}" --browser "$node_id" > "$work/missing.json"; then
    echo 'An absent browser was accepted' >&2
    exit 1
fi
jq -e '.error.stage == "browser" and .error.code == "missing_browser"' "$work/missing.json"

change reselected "${update[@]}"
jq -es '.[0].result.active == .[1].result.active' "$work/added.json" "$work/reselected.json"
"${load[@]}" frontend-browser | tee "$work/replacement.image"
check_loaded frontend-browser "$work/replacement.image"
"${receiver[@]}" --browser "$(jq -er '.result.image_id' "$work/replacement.image")" > "$work/restored.json"
sha256sum --check "$work/build.sha256"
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
