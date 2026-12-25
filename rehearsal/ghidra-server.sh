#!/usr/bin/env bash
# A throwaway Ghidra Server on this machine that holds one analyzed program of FFmpeg, for the spt-ghidra server.
. rehearsal/common.sh
image=$I/spt-ghidra-reader:latest; address=172.17.0.1; work=$W/ghidra; fixture=$R/tests/fixtures/ghidra-server
mkdir -p "$work"/{state/repositories,programs,project,settings}
box=(--pull=never --read-only --cap-drop=ALL --security-opt=no-new-privileges --user "$(id -u):$(id -g)" --network host
     --tmpfs '/tmp:rw,exec,nosuid,nodev,size=1g')
java='-Duser.home=/tmp -Djava.io.tmpdir=/tmp -Djava.awt.headless=true'
sed -n "/^cat > .*server.sh/,/^SH$/p" .github/ci/qualify-reader-server.sh | sed '1d;$d' |
    sed 's/SAN=DNS:$1/SAN=IP:$1/' > "$work/state/server.sh"
grep -q 'SAN=IP' "$work/state/server.sh"
docker run -d --name media-server "${box[@]}" -e "JAVA_TOOL_OPTIONS=$java" -e HOME=/tmp -v "$work/state:/state" \
    --entrypoint /bin/bash "$image" /state/server.sh $address > /dev/null
await() { for _ in $(seq 120); do docker logs media-server 2>&1 | grep "$1" > /dev/null && return; sleep 1; done; docker logs media-server; return 1; }
await 'Registered Ghidra Server'
admin() { docker exec media-server /bin/bash -c 'cd /opt/ghidra && exec support/launch.sh fg jre svrAdmin 256M \
    -DUserAdmin.invocation=svrAdmin ghidra.server.ServerAdmin /state/server.conf "$@"' admin "$@" > /dev/null 2>&1; }
admin -add writer; admin -add viewer; await "User 'viewer' added"
cp "$1" "$work/programs/ffprobe"
cp "$fixture/SeedServer.java" "$work/project/"
ghidra=(docker run --rm "${box[@]}" -e "JAVA_TOOL_OPTIONS=$java -Duser.name=writer" -e HOME=/tmp -e SEED_USER=writer -e SEED_PASSWORD=changeme
    -e GHIDRA_HEADLESS_JAVA_OPTIONS=-Dghidra.cacerts=/state/ca.crt -v "$work/state:/state:ro" -v "$work/programs:/programs:ro"
    -v "$work/project:/project" --entrypoint /opt/ghidra/support/analyzeHeadless "$image" /project seed)
timed ghidra-import "${ghidra[@]}" -import /programs/ffprobe
timed ghidra-seed "${ghidra[@]}" -scriptPath /project -preScript SeedServer.java $address Media ffprobe av_probe_input_format3
grep -q 'seeded /products/v1' "$OUT/ghidra-seed.out"
admin -grant viewer +r Media; await "granted to repository 'Media': viewer (read-only)"
jq -n --arg host $address '{id: "media", host: $host, port: 13100, username: "viewer"}' > "$work/settings/server.json"
cp "$work/state/ca.crt" "$work/settings/"
printf changeme > "$work/settings/password"; chmod 600 "$work/settings/password"
