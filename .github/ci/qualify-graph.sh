#!/usr/bin/env bash
# Opt-in synthetic trial on a disposable Linux Docker runner.
set -euo pipefail
work="${RUNNER_TEMP:?}/spt-graph"
image=spt-gitnexus:qualified
if [[ $1 == send ]]; then
    mkdir -m 0700 "$work"
    node=$(awk '$1 == "FROM" {print $2; exit}' images/frontend-node-toolchain/Dockerfile)
    [[ $node =~ ^docker.io/library/node:22-bookworm-slim@sha256:[a-f0-9]{64}$ ]]
    # Stage only public image inputs with explicit mode 0600.
    stage="$work/stage"
    for file in common/{entrypoint.sh,logging.sh,emit-job-report.py,emit-artifact-manifest.py,spt-stub-tool.sh} \
                schemas/*.schema.json images/base/Dockerfile images/gitnexus/{Dockerfile,gitnexus.sh} \
                images/gitnexus/scripts/{patch-gitnexus-offline-ladybug.sh,patch_pool.py}; do
        install -D -m 0600 "$file" "$stage/$file"
    done
    docker build -f "$stage/images/base/Dockerfile" -t spt-base:graph "$stage"
    docker build -f "$stage/images/gitnexus/Dockerfile" -t "$image" \
        --build-arg BASE_IMAGE=spt-base:graph --build-arg NODE_IMAGE="$node" \
        --build-arg GITNEXUS_VERSION=1.6.3 \
        --build-arg GITNEXUS_SOURCE_COMMIT=247b1bd556685d68e893333144c928e48e01dfb8 "$stage"
    echo "Sending $image $(docker image inspect --format '{{.Id}}' "$image")"
    docker image save --output "$work/image.tar" "$image"
    python3.11 scripts/image_config_id.py < "$work/image.tar" > "$work/image.config"
    git archive -o "$work/receiver.tar" HEAD -- scripts/image_config_id.py scripts/check_runtime_mounts.py \
        scripts/qualify_gitnexus.py scripts/gitnexus_mcp.py docs/tasks/{gitnexus-reuse,linux-container-access}.md
    sha256sum "$work/image.tar" "$work/image.config" "$work/receiver.tar" > "$work/image.sha256"
    stat --printf='%s bytes\n' "$work/image.tar"
    exit 0
fi

[[ $1 == receive && $(docker context show) == spt-graph-receiver ]]
images=$(docker image ls --all --quiet)
[[ -z $images ]]
sha256sum --check "$work/image.sha256"
mkdir -m 0700 "$work/receiver"
tar -xf "$work/receiver.tar" -C "$work/receiver"
cd "$work/receiver"
docker image load --input "$work/image.tar"
id=$(docker image inspect --format '{{.Id}}' "$image")
echo "Restored $image $id, expected config $(cat "$work/image.config")"
docker image save "$id" | python3.11 scripts/image_config_id.py | cmp - "$work/image.config"
umask 077
python3.11 -B scripts/check_runtime_mounts.py --engine docker --mode host --parent "$work" "$id"
python3.11 -B scripts/qualify_gitnexus.py --engine docker --output "$work/fixture" "$id"
jq -e '.restored and .operator_mismatch_refused and .without_source and (.generations | unique | length == 2)' \
    "$work/fixture/result.json"
