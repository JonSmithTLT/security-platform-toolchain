#!/usr/bin/env bash
# cppcheck and clang-tidy on the whole project, then servers under load: many clients, two large projects, too little memory.
. rehearsal/common.sh
source_code n4.4
record() {  # In place and at /workspace, as docs/tasks/native-build.md says.
    cp -r "$W/projects/FFmpeg" "$W/checked"
    docker run --rm --init --network none --user "$(id -u):$(id -g)" -v "$W/checked:/workspace" -w /workspace $I/spt-native-rocky8:latest \
        build -- bash -c "./configure --disable-x86asm --disable-doc && record-compile-commands make -j$(nproc) ffmpeg"
}
timed record record
jq length "$W/checked/compile_commands.json" | tee -a "$OUT/diary.txt"
analyze() {
    mkdir -p "$W/analysis"
    docker run "${limits[@]}" --name analysis --init --tmpfs /tmp:rw,exec,nosuid,nodev,size=4g -e JOB_ID=analysis -v "$W/checked:/workspace:ro" \
        -v "$W/analysis:/artifacts" $I/spt-native-rocky8:latest analyze-source --cores all --analysis-timeout "$1"
}
timed analysis analyze "$1" || true
cp -r "$W/analysis" "$OUT/analysis" || true

say "servers with two large projects"
git clone -q --depth 1 -b REL_17_0 https://github.com/postgres/postgres.git "$W/projects/postgres"
timed servers-setup python3.12 mcp-servers/setup.py --projects "$W/projects" --exports "$W/exports" --no-clients < /dev/null
for client in 1 2 3; do python3.12 rehearsal/ask.py ~/.config/spt-mcp "$W/stop" "$OUT/answers-$client.jsonl" "$W/projects/FFmpeg" 2>> "$OUT/ask.err" & done
sed 's/av_probe_input_format3/heap_prepare_insert/; s/av_probe_input_format2/heap_insert/; s/struct AVFormatContext.probe_score/struct HeapTupleHeaderData.t_infomask/; s/has("probe_score")/has("t_infomask")/; s#libavformat/format.c#src\/backend\/access\/heap\/heapam.c#' \
    rehearsal/ask.py > "$W/ask-postgres.py"
python3.12 "$W/ask-postgres.py" ~/.config/spt-mcp "$W/stop" "$OUT/answers-postgres.jsonl" "$W/projects/postgres" 2>> "$OUT/ask.err" &
for _ in $(seq $((${2:-40} * 2))); do docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' | sed "s/^/$(date -u +%H:%M:%S) /" >> "$OUT/stats.txt"; sleep 28; done
python3.12 mcp-servers/status.py > "$OUT/servers.txt" 2>&1 || true
say "too little memory for the source server"
timed servers-small python3.12 mcp-servers/setup.py --projects "$W/projects" --exports "$W/exports" --no-clients --source-memory-mb 2048 < /dev/null || true
sleep $((${2:-40} * 15))
python3.12 mcp-servers/status.py > "$OUT/servers-small.txt" 2>&1 || true
touch "$W/stop"; wait
for one in $(docker ps -aq --filter name=spt-mcp); do
    docker inspect "$one" --format '{{.Name}} restarts {{.RestartCount}}, killed for memory {{.State.OOMKilled}}, {{.State.Health.Status}}' | tee -a "$OUT/diary.txt"
    docker logs "$one" > "$OUT/$(docker inspect "$one" --format '{{slice .Name 1}}').log" 2>&1
done
say "done"
