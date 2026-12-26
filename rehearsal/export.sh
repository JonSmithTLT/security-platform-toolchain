#!/usr/bin/env bash
# The full export of the largest binary, or with big of one with over 100 MB, stopped on the way and resumed, then indexed and asked for.
# export.sh MINUTES STOP_AFTER_SECONDS [big]   how long the export may take before it is stopped and what is there is kept
. rehearsal/common.sh
source_code n4.4
timed plain-build plain_build
mkdir -p "$W/sample"; cp "$W/plain/ffmpeg" "$W/sample/ffmpeg"  # make strips it, as in a release.
nm "$W/plain/ffmpeg_g" | grep -i ' t ' | gzip > "$OUT/symbols.txt.gz"
if [ "${3:-}" = big ]; then cp "$(readlink -f "$(command -v node)")" "$W/sample/ffmpeg"; nm "$W/sample/ffmpeg" | grep -i ' t ' | gzip > "$OUT/symbols.txt.gz"; fi
ls -l "$W/sample" | tee -a "$OUT/diary.txt"
end=$((SECONDS + $1 * 60))
export_it() {  # NAME [OPTIONS]
    local name=$1; shift
    docker run --name "$name" "${limits[@]:1}" --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m -v "$W/sample:/sample:ro" -v "$W/exports:/artifacts" \
        $I/spt-ghidra-reader:latest export-verbose /sample/ffmpeg --output /artifacts/ffmpeg --cores all "$@" > "$OUT/$name.json" 2> "$OUT/$name.err" || true
    say "$name: exit $(docker inspect "$name" --format '{{.State.ExitCode}}, killed for memory {{.State.OOMKilled}}')"
}
( while [ ! -f "$W/stop" ]; do
    echo "$(date -u +%H:%M:%S) $(docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' | head -1) $(du -sm "$W/exports" | cut -f1) MB, scratch $(du -scm "$W"/exports/spt-scratch-* 2>/dev/null | tail -1 | cut -f1) MB $(jq -c '{phase,step,current,processed,total}' "$(find "$W/exports" -name heartbeat.json | head -1)" 2>/dev/null)"
    sleep 55; done ) > "$OUT/export-watch.txt" 2>&1 &
( most=0; while [ ! -f "$W/stop" ]; do now=$(du -scm "$W"/exports/spt-scratch-* 2>/dev/null | tail -1 | cut -f1); if [ "${now:-0}" -gt $most ]; then most=$now; echo "$(date -u +%H:%M:%S) $most MB" >> "$OUT/scratch-most.txt"; fi; sleep 3; done ) &
export_it export-1 & running=$!
# Stop it once in the middle of part 2.
until grep -q '"part": *2' "$OUT/export-1.err" 2>/dev/null || ! kill -0 $running 2>/dev/null || [ $SECONDS -gt $end ]; do sleep 20; done
for _ in $(seq "${2:-300}"); do kill -0 $running 2>/dev/null || break; sleep 1; done
if kill -0 $running 2>/dev/null; then say "stop"; docker stop -t 60 export-1 > /dev/null || true; fi
wait $running
if [ $SECONDS -lt $end ]; then
    export_it export-2 --resume & running=$!
    while kill -0 $running 2>/dev/null && [ $SECONDS -lt $end ]; do sleep 20; done
    if kill -0 $running 2>/dev/null; then say "no time left, stop"; docker stop -t 60 export-2 > /dev/null || true; fi
    wait $running
fi
du -sm "$W/exports/ffmpeg" | tee -a "$OUT/diary.txt"; ls -l "$W/exports/ffmpeg" | tee -a "$OUT/diary.txt"
cp "$W"/exports/ffmpeg/*.json "$OUT/" 2>/dev/null || true
cat "$W"/exports/ffmpeg/records/* 2>/dev/null | head -c 3000 > "$OUT/records-sample.txt" || true
for part in "$W"/exports/ffmpeg/records/*; do
    if [[ $part == *.gz ]]; then zcat "$part"; else cat "$part"; fi
done | jq -rc 'select(.kind == "function") | [.address, .name, .status, (.size // .body_size)] | @tsv' 2>> "$OUT/functions.err" | gzip > "$OUT/functions.tsv.gz" || true
sha256sum "$W/sample/ffmpeg" | tee -a "$OUT/diary.txt"
# The records of the functions, so that the check of the C can be run on them again elsewhere.
for part in "$W"/exports/ffmpeg/records/function-*; do
    if [[ $part == *.gz ]]; then zcat "$part"; else cat "$part"; fi
done | zstd -q -T0 -10 > "$OUT/functions.jsonl.zst" || true
ls -l "$OUT/functions.jsonl.zst" | tee -a "$OUT/diary.txt"
say "servers"
timed servers-setup python3.12 mcp-servers/setup.py --projects "$W/projects" --exports "$W/exports" --no-clients --search-memory-mb 4096 < /dev/null || true
rm -f "$W/stop-ask"; python3.12 rehearsal/ask.py ~/.config/spt-mcp "$W/stop-ask" "$OUT/answers.jsonl" "$W/projects/FFmpeg" 2> "$OUT/ask.err" &
for _ in $(seq 60); do
    python3.12 mcp-servers/status.py > "$OUT/servers.txt" 2>&1 || true
    curl -s --noproxy '*' -H "Authorization: Bearer $(cat ~/.config/spt-mcp/token)" -d '{}' -H 'Content-Type: application/json' http://127.0.0.1:8803/v1/status > "$OUT/collection.json" || true
    if ! jq -e '[.. | .state? // empty] | any(. == "running" or . == "queued")' "$OUT/collection.json" > /dev/null && grep -q ffmpeg "$OUT/collection.json"; then break; fi
    sleep 20
done
for query in av_probe_input_format3 'Unrecognized option' mov_read_header; do
    curl -s --noproxy '*' -H "Authorization: Bearer $(cat ~/.config/spt-mcp/token)" -H 'Content-Type: application/json' \
        -d "$(jq -n --arg q "$query" '{query: $q, limit: 5}')" http://127.0.0.1:8803/v1/search >> "$OUT/searches.json"; echo >> "$OUT/searches.json"
done
touch "$W/stop" "$W/stop-ask"; wait
for one in $(docker ps -aq --filter name=spt-mcp); do docker logs "$one" > "$OUT/$(docker inspect "$one" --format '{{slice .Name 1}}').log" 2>&1; done
say "done"
