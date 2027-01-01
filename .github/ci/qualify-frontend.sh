#!/usr/bin/env bash
# Disposable Linux x86-64 Docker runner. Only the sender needs network access.
set -euo pipefail
shopt -s inherit_errexit
umask 077
work="${RUNNER_TEMP:?}/spt-ui"
image=localhost/spt-frontend:1
bare=$image-no-browsers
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
    for file in Makefile requirements/frontend/package{,-lock,-1.0,-lock-1.0}.json images/frontend/{Dockerfile,check.cjs} \
                images/tools-base/{Dockerfile,Dockerfile.node,own-name.c,requirements.txt} schemas/*.schema.json \
                common/{spt-packages.sh,entrypoint.sh,logging.sh,emit-job-report.py,emit-artifact-manifest.py} \
                commands/{answer,command_help,job_answers}.py common/frontend/*.{sh,cjs} common/frontend/playwright-test/index.{js,mjs} \
                data-bundles/fetch/fetch-frontend-npm-cache.sh; do
        install -D -m 0600 "$file" "$stage/$file"
    done
    # This builds the base and Node too.
    FRONTEND_ENGINE=docker NODE_IMAGE="$node" bash "$stage/data-bundles/fetch/fetch-frontend-npm-cache.sh"
    # As a person builds it. The build without browsers is the first part of the other one.
    for browsers in no yes; do
        make -C "$stage" -o node frontend BROWSERS="$browsers" REGISTRY=localhost TAG=1 NODE_IMAGE="$node"
    done
    for input in "$stage"/requirements/frontend/package{,-lock,-1.0,-lock-1.0}.json; do
        [[ $(stat -c %a "$input") == 600 ]]
    done
    [[ $(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$bare") == 1-no-browsers ]]
    save bare "$bare"
    # The build starts Chromium and Firefox once each. The receiver starts both
    # again and checks the saved UI with Chromium.
    save image "$image"
    python3.12 -B tests/containers/layers_once.py "$work/image.tar" node_modules ms-playwright
    # An image of somebody's own starts from a name of before 2.2.1, as root and with a user of its own.
    for old in frontend-node-toolchain frontend-browser; do
        docker build -t "localhost/own-$old" -f - examples/react-app <<END
FROM localhost/spt-$old:1
COPY . /app
WORKDIR /app
RUN --network=none npm install --ignore-scripts && npm run build && chown -R spt /app
USER spt
END
        docker run --rm --init --network none "localhost/own-$old" npm test
    done
    docker run --rm --init --network none localhost/own-frontend-browser playwright test --reporter=list | tee "$work/own.log"
    grep -q '^ *6 passed' "$work/own.log"
    # The image page uses the public name. Run its first command as it is written.
    docker tag "$image" registry.internal/security-platform/spt-frontend:latest
    python3.12 scripts/check_docs.py --run frontend
    bash .github/ci/check-react-app.sh "$image"
    bash .github/ci/check-evidence-app.sh "$image"
    python3.12 -B tests/containers/qualify_frontend_tools.py "$image" "$bare"
    exit 0
fi

[[ $1 == receive && $(docker context show) == spt-frontend-receiver ]]
images=$(docker image ls --all --quiet)
[[ -z $images ]]

check=(python3.12 -B -E -s tests/containers/qualify_frontend.py --engine docker --output "$work/build")
bare_id=$(load bare "$bare")
other=12345
if [[ $(id -u) == "$other" ]]; then other=12346; fi
docker run --rm --pull=never --network=none --read-only --cap-drop=ALL \
    --user "$other:$other" -v "$work/stage/requirements/frontend:/inputs:ro" \
    --entrypoint /bin/sh "$bare_id" -ec 'test -f /inputs/package.json && test ! -r /inputs/package.json'
"${check[@]}" "$bare_id" | tee "$work/build-only.json"
jq -e --argjson uid "$(id -u)" --argjson gid "$(id -g)" '.status == "ok" and .data.uid == $uid
    and .data.gid == $gid and .data.build.tests == 2 and .data.browser.status == "unavailable"' \
    "$work/build-only.json"
sha256sum "$work/build/build.json" > "$work/build.sha256"

# This build has no browser, and the check must say so.
if "${check[@]}" --browser "$bare_id" > "$work/missing.json"; then
    echo 'An absent browser was accepted' >&2
    exit 1
fi
jq -e '.error.stage == "browser" and .error.code == "MISSING_BROWSER"' "$work/missing.json"

# The image of the release arrives later and checks the sites that were built before.
image_id=$(load image "$image")
"${check[@]}" --browser "$image_id" | tee "$work/verified.json"
jq -es '.[0].data.build == .[1].data.build and .[1].data.browser.status == "ok"
    and (.[1].data.browser.views | length == 3)' "$work/build-only.json" "$work/verified.json"
sha256sum --check "$work/build.sha256"
# Start Chromium and Firefox with the runner's ID and a read-only container. The saved build has the Playwright package.
docker run --rm --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --tmpfs /tmp:rw,nosuid,nodev --shm-size=256m --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$work/build/proof:/proof:ro" -v "$PWD/images/frontend/check.cjs:/check.cjs:ro" \
    --workdir /proof --entrypoint node "$image_id" /check.cjs | tee "$work/browsers.log"
grep -q '^firefox .* ok$' "$work/browsers.log"
echo "Reading every answer that was kept with the one reader"
python3.12 -I tests/one_reader.py "$work"
