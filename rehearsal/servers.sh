#!/usr/bin/env bash
# servers.sh MEMORY_MB MINUTES   Two large projects in the source server, asked about by four clients.
. rehearsal/common.sh
source_code n4.4
memory=$1; shift
say "servers with two large projects"
git clone -q --depth 1 -b REL_17_0 https://github.com/postgres/postgres.git "$W/projects/postgres"
timed servers-setup python3.12 mcp-servers/setup.py --projects "$W/projects" --exports "$W/exports" --no-clients --source-memory-mb "$memory" < /dev/null
for client in 1 2 3; do python3.12 rehearsal/ask.py ~/.config/spt-mcp "$W/stop" "$OUT/answers-$client.jsonl" "$W/projects/FFmpeg" 2>> "$OUT/ask.err" & done
sed 's/av_probe_input_format3/heap_prepare_insert/; s/av_probe_input_format2/heap_insert/; s/struct AVFormatContext.probe_score/struct HeapTupleHeaderData.t_infomask/; s/has("probe_score")/has("t_infomask")/; s#libavformat/format.c#src\/backend\/access\/heap\/heapam.c#' \
    rehearsal/ask.py > "$W/ask-postgres.py"
python3.12 "$W/ask-postgres.py" ~/.config/spt-mcp "$W/stop" "$OUT/answers-postgres.jsonl" "$W/projects/postgres" 2>> "$OUT/ask.err" &
for _ in $(seq $((${1:-60} * 2))); do docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' | sed "s/^/$(date -u +%H:%M:%S) /" >> "$OUT/stats.txt"; sleep 28; done
python3.12 mcp-servers/status.py > "$OUT/servers.txt" 2>&1 || true
touch "$W/stop"; wait
for one in $(docker ps -aq --filter name=spt-mcp); do
    docker inspect "$one" --format '{{.Name}} restarts {{.RestartCount}}, killed for memory {{.State.OOMKilled}}, {{.State.Health.Status}}' | tee -a "$OUT/diary.txt"
    docker logs "$one" > "$OUT/$(docker inspect "$one" --format '{{slice .Name 1}}').log" 2>&1
done
say "done"
