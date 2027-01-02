#!/usr/bin/env bash
# Check one reader image against a real Ghidra Server. The server is the one of the same Ghidra
# release, from the same image, in a throwaway container on a network without a way out.
# Usage: qualify-reader-server.sh IMAGE
set -euo pipefail
umask 077
image=${1:?Give the reader image}
root=$(cd "$(dirname "$0")/../.." && pwd)
fixture="$root/tests/fixtures/ghidra-server"
work=$(mktemp -d)
operator="$(id -u):$(id -g)"
network="spt-reader-server-$$"
server="ghidra-server-$$"
# The server runs with its default options, so it takes the account's name from the client's own user name.
# Ghidra Server gives every new account this password for one day. The reader must work with it.
initial=changeme
# Where SPT keeps a login itself.
login="spt-ghidra-check-$$"

finish() {
    # Every container of this script is on this network, also one that a stop left running.
    docker ps --all --quiet --filter "network=$network" | xargs -r docker rm --force --volumes > /dev/null 2>&1 || true
    docker network rm "$network" "spt-reader-server-$$_default" > /dev/null 2>&1 || true
    docker volume rm "$login" > /dev/null 2>&1 || true
    rm -rf -- "$work"
}
trap finish EXIT
docker network create --internal "$network" > /dev/null

limits=(--pull=never --read-only --cap-drop=ALL --security-opt=no-new-privileges --user "$operator"
    --network "$network" --tmpfs '/tmp:rw,exec,nosuid,nodev,size=1g')
java_options='-Duser.home=/tmp -Djava.io.tmpdir=/tmp -Djava.awt.headless=true'
mkdir "$work"/{state,programs,project,out,settings}
mkdir "$work/state/repositories"

echo "Starting a Ghidra Server"
cat > "$work/state/server.sh" <<'SH'
set -eu
features=/opt/ghidra/Ghidra/Features
classes=$(sed -n 's/^wrapper.java.classpath.[0-9]*=//p' "$features/GhidraServer/data/classpath.frag" \
    | sed 's#${ghidra_home}#/opt/ghidra#' | paste -sd:)
# A restart keeps the certificate.
[ -f /state/ca.crt ] || keytool -genkeypair -keystore /state/key.p12 -storetype PKCS12 -alias server -storepass throwaway \
    -keyalg RSA -keysize 2048 -dname "CN=$1" -ext "SAN=DNS:$1" -ext KU=digitalSignature,keyEncipherment \
    -ext EKU=serverAuth -validity 2 2> /dev/null
[ -f /state/ca.crt ] || keytool -exportcert -rfc -keystore /state/key.p12 -storepass throwaway -alias server \
    -file /state/ca.crt 2> /dev/null
echo 'ghidra.repositories.dir=/state/repositories' > /state/server.conf
cd /opt/ghidra
exec java -Xmx512m -Djava.net.preferIPv4Stack=true -Dghidra.home=/opt/ghidra \
    -Dclasspath_frag="$features/GhidraServer/data/classpath.frag" -Dghidra.keystore=/state/key.p12 \
    -Dghidra.password=throwaway -cp "$classes" ghidra.server.remote.GhidraServer \
    -a0 "-ip$1" -p13100 /state/repositories
SH
docker run --detach --name "$server" "${limits[@]}" --network-alias other-name \
    -e "JAVA_TOOL_OPTIONS=$java_options" -e HOME=/tmp -v "$work/state:/state:rw,Z" --entrypoint /bin/bash "$image" /state/server.sh "$server" > /dev/null
await() {
    for _ in $(seq 1 120); do
        if grep -q "$1" < <(docker logs "$server" 2>&1); then return 0; fi
        sleep 0.5
    done
    echo "The server never logged: $1" >&2
    docker logs "$server" >&2
    exit 1
}
await 'Registered Ghidra Server'
admin() {
    docker exec "$server" /bin/bash -c 'cd /opt/ghidra && exec support/launch.sh fg jre svrAdmin 256M \
        -DUserAdmin.invocation=svrAdmin ghidra.server.ServerAdmin /state/server.conf "$@"' admin "$@" > /dev/null 2>&1
}
admin -add writer
admin -add viewer
await "User 'writer' added"
await "User 'viewer' added"

echo "Saving two analyzed programs on it, one of them in two revisions"
cc -g -O1 -fPIC -shared -o "$work/programs/libsensor.so" "$fixture/sensor.c"
cc -g -O1 -no-pie -o "$work/programs/station" "$fixture/station.c" -L"$work/programs" -lsensor
cp "$fixture/SeedServer.java" "$work/project/"
ghidra=(docker run --rm "${limits[@]}" -e "JAVA_TOOL_OPTIONS=$java_options -Duser.name=writer" -e HOME=/tmp
    -e SEED_USER=writer -e "SEED_PASSWORD=$initial"
    -e GHIDRA_HEADLESS_JAVA_OPTIONS=-Dghidra.cacerts=/state/ca.crt
    -v "$work/state:/state:ro,z" -v "$work/programs:/programs:ro,Z" -v "$work/project:/project:rw,Z"
    --entrypoint /opt/ghidra/support/analyzeHeadless "$image" /project seed)
"${ghidra[@]}" -import /programs/libsensor.so /programs/station > "$work/import.log" 2>&1
"${ghidra[@]}" -scriptPath /project -preScript SeedServer.java "$server" Weather station poll_sensor \
    > "$work/seed.log" 2>&1
grep -q 'seeded /products/v1' "$work/seed.log" || { tail -n 60 "$work/seed.log" >&2; exit 1; }
admin -grant viewer +r Weather
await "granted to repository 'Weather': viewer (read-only)"

jq -n --arg host "$server" '{id: "weather-lab", host: $host, port: 13100, username: "viewer"}' \
    > "$work/settings/server.json"
printf '%s' "$initial" > "$work/settings/password"
cp "$work/state/ca.crt" "$work/settings/ca.crt"
reader=(docker run --rm -i "${limits[@]}" -v "$work/settings:/run/spt:ro,z" -v "$work/out:/out:rw,z" "$image")

# What the server holds must be the same before and after all reads, its accounts and their passwords too. Its log is not
# part of it. The first password of an account ends after a day, and a reader that set it again would write it here.
stored() (
    cd "$work/state/repositories"
    find . -type f ! -name '*.log' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
)
stored > "$work/before"

check() {
    if ! jq -e "$2" "$1" > /dev/null; then
        echo "Expected $2, got:" >&2
        cat "$1" >&2
        exit 1
    fi
}

echo "Storing a login that a person types and one from a folder"
python3 -B "$root/tests/containers/check_ghidra_login.py" leftovers --image "$image" --name "$login" \
    --network "$network" --ca "$work/settings/ca.crt"
python3 -B "$root/tests/containers/check_ghidra_login.py" ask --image "$image" --name "$login" \
    --network "$network" --host "$server" --ca "$work/settings/ca.crt" --password "$initial"
stored_reader=(docker run --rm -i "${limits[@]}" --user "$(id -u):60999" -v "$login:/run/spt:ro" -v "$work/out:/out:rw,z" "$image")
"${stored_reader[@]}" repositories > "$work/stored.json" || true
check "$work/stored.json" '[.data.rows[].repository] == ["Weather"]'

echo "Reading and exporting as an account that may only read"
"${reader[@]}" repositories > "$work/repositories.json" || true
check "$work/repositories.json" '[.data.rows[].repository] == ["Weather"]'
"${reader[@]}" browse --repository Weather --path /products/v1 > "$work/browse.json" || true
check "$work/browse.json" '[.data.rows[] | [.name, .revision]] == [["libsensor.so", 1], ["station", 2]]'
saved=(--repository Weather --path /products/v1/station)
# These name no folder, as their help has it. The listing then has the name of the program.
mkdir "$work/listing"
listed=(docker run --rm "${limits[@]}" --user "$(id -u):60999" -v "$login:/run/spt:ro" -v "$work/listing:/artifacts:rw,z" "$image")
"${listed[@]}" read "${saved[@]}" > "$work/read.json" || true
check "$work/read.json" '.error == null and (.data.rows | length) == 10'
"${listed[@]}" export "${saved[@]}" > "$work/listing.json" 2> /dev/null || true
check "$work/listing.json" '.error == null'
"${listed[@]}" verify-export /artifacts/station > "$work/verified.json" || true
check "$work/verified.json" '.error == null and .status == "ok"'
for revision in 1 2; do
    "${stored_reader[@]}" export-verbose "${saved[@]}" --revision "$revision" --output "/out/r$revision" \
        --heartbeat-seconds 1 > "$work/r$revision.json" 2> "$work/r$revision.err" &
done
"${stored_reader[@]}" export-verbose "${saved[@]}" --output /out/newest > "$work/newest.json" 2> /dev/null &
wait
check "$work/newest.json" '.error == null and .data.state == "complete"'
for revision in 1 2; do
    check "$work/r$revision.json" '.error == null and .data.state == "complete" and .data.errors == 0'
    # The progress says that this is a copy, which has no time limit, and goes on through all three parts.
    grep '^{' "$work/r$revision.err" | jq -s '[.[] | .data | select(.progress != null) | .progress + {phase}]' > "$work/steps.json"
    check "$work/steps.json" 'any(.[]; .phase == "copy" and .name == "connect" and .part_limit_seconds == null)
        and (map(.part) | unique) == [1, 2, 3]'
    # What the program file says of itself is known from the copy of it that the server keeps.
    check "$work/out/r$revision/manifest.json" '.program.facts | .format == "ELF" and .kind == "program" and .languages.names == ["C"]
        and .stripped == false and .debug_info.in_file and .debug_info.used'
done

echo "Stopping an export and finishing it while the server is down"
stopped=$(docker run --detach "${limits[@]}" -v "$work/settings:/run/spt:ro,z" -v "$work/out:/out:rw,z" \
    "$image" export-verbose "${saved[@]}" --revision 2 --output /out/stopped --checkpoint-every 1 \
    --heartbeat-seconds 1 --stall-function main)
for _ in $(seq 1 240); do
    if jq -e '.current.name == "main"' "$work/out/stopped/.progress.json" > /dev/null 2>&1; then break; fi
    sleep 0.5
done
docker kill "$stopped" > /dev/null
docker rm --volumes "$stopped" > /dev/null
stored | cmp - "$work/before"
docker stop "$server" > /dev/null
"${reader[@]}" export-verbose "${saved[@]}" --revision 2 --output /out/stopped --resume \
    > "$work/resumed.json" 2> /dev/null || true
check "$work/resumed.json" '.error == null and .data.runs == 2'
docker start "$server" > /dev/null

echo "Keeping one server running for two clients, through a crash of each part and a restart of the server"
shared="$work/shared"
mkdir "$shared"
cp "$root/mcp-servers/compose.yml" "$shared/"
python3 -I -c 'import secrets; print(secrets.token_urlsafe(32))' > "$shared/token"
port=$(python3 -I -c 'import socket; s = socket.create_server(("127.0.0.1", 0)); print(s.getsockname()[1])')
cat > "$shared/.env" <<ENV
SPT_NAME='spt-reader-server-$$'
SPT_TOKEN_ID='check'
SPT_PROJECTS='$shared'
SPT_PROJECTS_TARGET='/projects'
SPT_UID='$(id -u)'
SPT_GID='$(id -g)'
SPT_MCP_IMAGE='none'
SPT_EXPORTS='$shared'
SPT_DOCUMENTS='$shared'
SPT_GHIDRA_IMAGE='$image'
SPT_GHIDRA_PORT='$port'
SPT_GHIDRA_LOGIN='$login'
SPT_GHIDRA_HEAP_MB='3584'
SPT_GHIDRA_MEMORY_MB='7680'
COMPOSE_PROFILES='ghidra'
ENV
# The network of the Ghidra Server publishes no ports.
cat > "$shared/compose.override.yml" <<YAML
services:
  ghidra: {networks: [default, server]}
networks:
  server: {name: $network, external: true}
YAML
compose=(docker compose --project-directory "$shared" -f "$shared/compose.yml" -f "$shared/compose.override.yml")
"${compose[@]}" up --detach --wait ghidra > "$work/compose.log" 2>&1 || { cat "$work/compose.log" >&2; exit 1; }
python3 -B "$root/tests/containers/check_ghidra_login.py" private --name "$login" --password "$initial" \
    --container "$("${compose[@]}" ps --quiet ghidra)"
if ! python3 -I "$root/tests/containers/check_shared_reader.py" --url "http://127.0.0.1:$port/mcp" --repository Weather \
    --binaries "$work/programs" \
    --container "$("${compose[@]}" ps --quiet ghidra)" --token-file "$shared/token" \
    --restart-server "docker restart $server" /products/v1/station:2 /products/v1/libsensor.so:1; then
    "${compose[@]}" logs ghidra >&2
    exit 1
fi
# The memory that the setup gives it, which is not the default, reaches Java and the container.
kept=$("${compose[@]}" ps --quiet ghidra)
[[ $(docker inspect --format '{{.HostConfig.Memory}}' "$kept") == $((7680 << 20)) ]]
grep -q -- '-Xmx3584m' < <(docker top "$kept" -eo pid,args)
"${compose[@]}" down > "$work/compose.log" 2>&1

echo "Comparing the same answers for an agent that starts its own reader"
for _ in $(seq 1 12); do
    if "${reader[@]}" repositories > "$work/restarted.json" 2> /dev/null; then break; fi
    sleep 1
done
if ! timeout 600 python3 -I "$root/tests/containers/check_stdio_reader.py" --reader "${reader[*]} mcp" --repository Weather \
    --binaries "$work/programs" /products/v1/station:2 /products/v1/libsensor.so:1 2> "$work/own-reader.log"; then
    echo "The check of an agent's own reader failed or took over 10 minutes. The end of its messages:" >&2
    tail -n 60 "$work/own-reader.log" >&2
    exit 1
fi

echo "Checking that each refusal says why"
check "$work/restarted.json" '.status == "ok"'
refused() {
    local code=$1 rc=0
    shift
    "$@" > "$work/refused.json" 2> /dev/null || rc=$?
    if [[ $rc != 1 ]] || ! jq -e --arg code "$code" '.error.code == $code' "$work/refused.json" > /dev/null; then
        echo "Expected $code, got:" >&2
        cat "$work/refused.json" >&2
        exit 1
    fi
}
refused REVISION_NOT_FOUND "${reader[@]}" export-verbose "${saved[@]}" --revision 3 --output /out/none1
refused REPOSITORY_NOT_FOUND "${reader[@]}" export-verbose --repository Other --path /x --revision 1 \
    --output /out/none2
refused PATH_NOT_FOUND "${reader[@]}" export-verbose --repository Weather --path /products --revision 1 \
    --output /out/none5
# The server answers under this name too, but its certificate is not for it.
settings() { jq "$1" "$work/server.json" > "$work/settings/server.json"; }
cp "$work/settings/server.json" "$work/server.json"
for change in '.host = "other-name" CERTIFICATE_NOT_TRUSTED' '.host = "no-such-host" SERVER_NOT_FOUND' \
    '.port = 14100 CONNECTION_FAILED'; do
    settings "${change% *}"
    refused "${change##* }" "${reader[@]}" repositories
    refused "${change##* }" "${reader[@]}" export-verbose "${saved[@]}" --revision 2 \
        --output "/out/none-${change##* }"
done
settings .
mv "$work/settings/ca.crt" "$work/ca.crt"
refused CERTIFICATE_NOT_TRUSTED "${reader[@]}" repositories
refused CERTIFICATE_NOT_TRUSTED "${reader[@]}" export-verbose "${saved[@]}" --revision 2 --output /out/none3
mv "$work/ca.crt" "$work/settings/ca.crt"
chmod 755 "$work/settings"
chmod 644 "$work/settings/password"
refused PASSWORD_EXPOSED "${reader[@]}" repositories
refused PASSWORD_EXPOSED "${reader[@]}" export-verbose "${saved[@]}" --revision 2 --output /out/none6
chmod 700 "$work/settings"
printf 'wrong' > "$work/settings/password"
if python3 -B "$root/mcp-servers/ghidra_login.py" --image "$image" --name "$login" --network "$network" \
    --from "$work/settings" > "$work/wrong.log" 2>&1 || ! grep -q LOGIN_REFUSED "$work/wrong.log"; then
    cat "$work/wrong.log" >&2
    exit 1
fi
printf '%s' "$initial" > "$work/settings/password"
python3 -B "$root/tests/containers/check_ghidra_login.py" folder --image "$image" --name "$login" \
    --network "$network" --ca "$work/settings/ca.crt"
printf 'wrong' > "$work/settings/password"
# A wrong login replaced nothing, and the one from the folder works.
"${stored_reader[@]}" repositories > "$work/stored.json" || true
check "$work/stored.json" '.status == "ok"'
refused LOGIN_REFUSED "${reader[@]}" repositories
refused LOGIN_REFUSED "${reader[@]}" export-verbose "${saved[@]}" --revision 2 --output /out/none4

# The restart folded the server's own index of the files. Everything else must be the same.
diff <(stored | grep -v '/~index\.\|/~journal\.') <(grep -v '/~index\.\|/~journal\.' "$work/before")
python3 -I - "$work/out" "$server" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

out, server = Path(sys.argv[1]), sys.argv[2]


def require(condition, label):
    if not condition:
        raise SystemExit(f"Server check failed for {label}")


def load(name):
    manifest = json.loads((out / name / "manifest.json").read_bytes())
    rows = {}
    for part in manifest["parts"]:
        data = (out / name / part["path"]).read_bytes()
        require(hashlib.sha256(data).hexdigest() == part["sha256"], f"part of {name}")
        rows.update({(row["kind"], row["id"]): row for row in map(json.loads, data.splitlines())})
    return manifest, rows


first, second, resumed, newest = (load(name) for name in ("r1", "r2", "stopped", "newest"))
require(newest[0]["source"] == second[0]["source"] and newest[1] == second[1], "an export without a revision, which takes the newest")
require(second[0]["source"] == {"server": "weather-lab", "repository": "Weather", "revision": 2,
                                "program_path": "/products/v1/station"}, "source")
require(second[0]["program"]["analyzed"] is True and second[0]["options"]["analysis"] == "saved", "saved analysis")
require(second[1] == resumed[1] and len(resumed[0]["runs"]) == 2, "resume without the server")
changed = {key for key in first[1].keys() | second[1].keys() if first[1].get(key) != second[1].get(key)}
functions = {row["name"]: row for (kind, _), row in second[1].items() if kind == "function" and not row["is_external"]}
poll = functions["poll_sensor"]
require(changed == {("function", poll["id"])} and poll["comments"]["function"] == "Reviewed on the server",
        "the one change between two revisions")
require("sensor_read" in poll["decompiled"]["c"] and poll["disassembly"], "C and disassembly")
require({row["name"] for row in poll["callers"]} == {"main"}, "callers")
require("report_failure" in {row["name"] for row in poll["callees"]}, "callees")
require(any(row["external"]["library"] == "libsensor.so" for row in poll["imported_calls"]), "the library of a call")
require(any("gave no reading" in row["value"] for row in functions["report_failure"]["strings"]), "strings")
struct = next(row for (kind, _), row in second[1].items() if kind == "data_type" and row["name"] == "station_config")
require([row["name"] for row in struct["members"]] == ["magic", "indoor", "outdoor", "interval_seconds"], "types")
for path in out.rglob("*"):
    if path.is_file():
        data = path.read_bytes()
        require(server.encode() not in data and b"changeme" not in data and b"viewer" not in data, f"private settings in {path.name}")
print(f"Verified {len(second[1])} records of a saved program, two revisions, a resume and the reason of each refusal")
PY
echo "The server holds exactly what it held before the reads"

echo "Opening the newest revision while somebody saves another one"
cp "$fixture/SaveAgain.java" "$work/project/"
"${compose[@]}" up --detach --wait ghidra > "$work/compose.log" 2>&1 || { cat "$work/compose.log" >&2; exit 1; }
save() {
    "${ghidra[@]}" -scriptPath /project -preScript SaveAgain.java "$server" Weather /products/v1/station poll_sensor > "$work/again.log" 2>&1
    grep -q 'saved revision 3' "$work/again.log" || { tail -n 60 "$work/again.log" >&2; exit 1; }
}
python3 -I "$root/tests/containers/check_newest_revision.py" --url "http://127.0.0.1:$port/mcp" --token-file "$shared/token" \
    --before "$work/opened" --saved "$work/saved" &
checking=$!
for _ in $(seq 1 120); do if [ -e "$work/opened" ]; then break; fi; sleep 0.5; done
save
touch "$work/saved"
wait "$checking"
"${compose[@]}" down > "$work/compose.log" 2>&1
