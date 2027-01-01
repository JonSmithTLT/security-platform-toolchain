#!/usr/bin/env bash
# Disposable Linux x86-64 Docker runner. Only the sender needs network access.
set -euo pipefail
shopt -s inherit_errexit
umask 077
work="${RUNNER_TEMP:?}/spt-ui"
carrier=localhost/spt-frontend-build:1
browser=localhost/spt-frontend-browser:1
node=localhost/spt-node:1

# Save an image, and the digest of its configuration. Another engine can give the same image another ID.
save() {
    docker image save --output "$work/$1.tar" "$2"
    python3.12 scripts/image_config_id.py < "$work/$1.tar" > "$work/$1.id"
}

load() {
    docker image load --input "$work/$1.tar" >&2
    rm -- "$work/$1.tar"
    docker image save "$2" | python3.12 scripts/image_config_id.py | cmp - "$work/$1.id" >&2
    docker image inspect --format '{{.Id}}' "$2"
}

if [[ $1 == send ]]; then
    mkdir -m 0700 "$work"
    # COPY retains input modes. Exercise owner-only originals.
    stage="$work/stage"
    for file in Makefile requirements/frontend/package{,-lock,-1.0,-lock-1.0}.json images/frontend-node-toolchain/Dockerfile \
                images/frontend-browser/{Dockerfile,check.cjs} \
                images/tools-base/{Dockerfile,Dockerfile.node,own-name.c,requirements.txt} schemas/*.schema.json \
                common/{spt-packages.sh,entrypoint.sh,logging.sh,emit-job-report.py,emit-artifact-manifest.py} \
                commands/{answer,command_help,job_answers}.py common/frontend/*.{sh,cjs} common/frontend/playwright-test/index.{js,mjs} \
                data-bundles/fetch/fetch-frontend-npm-cache.sh; do
        install -D -m 0600 "$file" "$stage/$file"
    done
    # This builds the base and Node too.
    FRONTEND_ENGINE=docker NODE_IMAGE="$node" bash "$stage/data-bundles/fetch/fetch-frontend-npm-cache.sh"
    docker build -t "$carrier" --build-arg NODE_IMAGE="$node" -f "$stage/images/frontend-node-toolchain/Dockerfile" "$stage"
    for input in "$stage"/requirements/frontend/package{,-lock,-1.0,-lock-1.0}.json; do
        [[ $(stat -c %a "$input") == 600 ]]
    done
    save node "$carrier"
    # The build starts Chromium and Firefox once each. The receiver starts both
    # again and checks the saved UI with Chromium.
    docker build -t "$browser" --build-arg TOOLCHAIN_IMAGE="$carrier" -f "$stage/images/frontend-browser/Dockerfile" "$stage"
    save browser "$browser"
    # The image pages use the public names. Run their first command as it is written.
    docker tag "$carrier" registry.internal/security-platform/spt-frontend-node-toolchain:latest
    docker tag "$browser" registry.internal/security-platform/spt-frontend-browser:latest
    python3.12 scripts/check_docs.py --run frontend-node-toolchain
    python3.12 scripts/check_docs.py --run frontend-browser
    bash .github/ci/check-react-app.sh "$carrier" "$browser"
    bash .github/ci/check-evidence-app.sh "$carrier" "$browser"
    python3.12 -B tests/containers/qualify_frontend_tools.py "$carrier" "$browser"
    exit 0
fi

[[ $1 == receive && $(docker context show) == spt-frontend-receiver ]]
images=$(docker image ls --all --quiet)
[[ -z $images ]]

check=(python3.12 -B -E -s tests/containers/qualify_frontend.py --engine docker --output "$work/build")
node_id=$(load node "$carrier")
other=12345
if [[ $(id -u) == "$other" ]]; then other=12346; fi
docker run --rm --pull=never --network=none --read-only --cap-drop=ALL \
    --user "$other:$other" -v "$work/stage/requirements/frontend:/inputs:ro" \
    --entrypoint /bin/sh "$node_id" -ec 'test -f /inputs/package.json && test ! -r /inputs/package.json'
"${check[@]}" "$node_id" | tee "$work/build-only.json"
jq -e --argjson uid "$(id -u)" --argjson gid "$(id -g)" '.status == "ok" and .data.uid == $uid
    and .data.gid == $gid and .data.build.tests == 2 and .data.browser.status == "unavailable"' \
    "$work/build-only.json"
sha256sum "$work/build/build.json" > "$work/build.sha256"

# The build image is no browser, and the check must say so.
if "${check[@]}" --browser "$node_id" > "$work/missing.json"; then
    echo 'An absent browser was accepted' >&2
    exit 1
fi
jq -e '.error.stage == "browser" and .error.code == "MISSING_BROWSER"' "$work/missing.json"

# The browser arrives later and checks the sites that were built before.
browser_id=$(load browser "$browser")
"${check[@]}" --browser "$browser_id" | tee "$work/verified.json"
jq -es '.[0].data.build == .[1].data.build and .[1].data.browser.status == "ok"
    and (.[1].data.browser.views | length == 3)' "$work/build-only.json" "$work/verified.json"
sha256sum --check "$work/build.sha256"
# Start Chromium and Firefox with the runner's ID and a read-only container. The saved build has the Playwright package.
docker run --rm --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --tmpfs /tmp:rw,nosuid,nodev --shm-size=256m --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$work/build/proof:/proof:ro" -v "$PWD/images/frontend-browser/check.cjs:/check.cjs:ro" \
    --workdir /proof --entrypoint node "$browser_id" /check.cjs | tee "$work/browsers.log"
grep -q '^firefox .* ok$' "$work/browsers.log"
echo "Reading every answer that was kept with the one reader"
python3.12 -I tests/one_reader.py "$work"
