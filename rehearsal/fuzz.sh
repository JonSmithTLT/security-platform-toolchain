#!/usr/bin/env bash
# The long one: three servers up all the time, and fuzzing on all cores beside them, with a kill, a stop and a resume.
# fuzz.sh MINUTES   how long the fuzzing lasts in all
. rehearsal/common.sh
minutes=$1
half=$((minutes * 30))
source_code n4.4
say "core_pattern: $(cat /proc/sys/kernel/core_pattern), core_pipe_limit: $(cat /proc/sys/kernel/core_pipe_limit), kernel $(uname -r)"
systemctl list-units --all 2>/dev/null | grep -iE 'coredump|apport' | tee -a "$OUT/diary.txt" || true
(while [ ! -e "$W/stop" ]; do
    echo "$(date -u +%H:%M:%S) dumps $(sudo find /var/lib/systemd/coredump /var/crash -type f -printf '%s\n' 2>/dev/null | awk '{n++; s+=$1} END {print n+0, s+0}') handlers $(pgrep -c 'systemd-coredum|apport' || true) free $(df --output=avail -m / | tail -1)"
    sleep 10
done) > "$OUT/dumps.txt" 2>/dev/null &
timed plain-build plain_build
file "$W/plain/ffmpeg" "$W/plain/ffmpeg_g" | tee -a "$OUT/diary.txt"

say "servers"
small_build() {
    mkdir -p "$W/small"; cd "$W/small"
    native bash -c "'$W/projects/FFmpeg/configure' --disable-x86asm --disable-doc --disable-network --disable-everything \
        --enable-protocol=file --enable-demuxer=mov,avi,wav --enable-decoder=mpeg4,aac && make -j$(nproc) ffprobe && strip -g -o ffprobe ffprobe_g"
    cd "$R"
}
timed small-build small_build
rehearsal/ghidra-server.sh "$W/small/ffprobe" || say "GHIDRA SERVER FAILED"
ghidra=(); program=
if [ -f "$W/ghidra/settings/password" ]; then ghidra=(--ghidra "$W/ghidra/settings" --ghidra-image $I/spt-ghidra-reader:latest); program=/products/v1/ffprobe; fi
timed servers-setup python3.12 mcp-servers/setup.py --projects "$W/projects" --exports "$W/exports" --no-clients "${ghidra[@]}" < /dev/null || true
python3.12 rehearsal/ask.py ~/.config/spt-mcp "$W/stop" "$OUT/answers.jsonl" "$W/projects/FFmpeg" $program 2> "$OUT/ask.err" &

for name in plain cmplog asan; do cd "$W"; timed "fuzz-build-$name" native "$R/rehearsal/fuzz-build.sh" "$W/projects/FFmpeg" $name "$(nproc)"; done
cd "$W"
for name in plain cmplog; do timed "package-$name" native spt-fuzz-package --target build-$name/tools/target_dem_fuzzer --output package-$name; done
timed package-asan native spt-fuzz-package --target build-asan/tools/target_dem_fuzzer --output package --plain package-plain --cmplog package-cmplog

say "seeds"
mkdir -p seeds; make=(-hide_banner -loglevel error -f lavfi -i testsrc=duration=0.2:size=32x32:rate=10 -f lavfi -i sine=duration=0.2)
for kind in avi mov mp4 mkv flv mpegts mpeg nut asf mxf gxf swf; do
    native ./plain/ffmpeg "${make[@]}" -c:v mpeg2video -c:a mp2 -y seeds/a.$kind 2>> "$OUT/seeds.err" ||
        native ./plain/ffmpeg "${make[@]}" -y seeds/a.$kind 2>> "$OUT/seeds.err" || rm -f seeds/a.$kind
done
for kind in wav aiff au caf ogg ac3 flac voc w64 rm wv tta; do
    native ./plain/ffmpeg -hide_banner -loglevel error -f lavfi -i sine=duration=0.05 -y seeds/s.$kind 2>> "$OUT/seeds.err" || rm -f seeds/s.$kind
done
printf '1\n00:00:01,000 --> 00:00:02,000\nhello\n' > seeds/t.srt
printf '#EXTM3U\n#EXTINF:1,\na.ts\n' > seeds/l.m3u8
find seeds -size 0 -delete; ls -l seeds | tee -a "$OUT/diary.txt"

fuzz() {  # NAME SECONDS [OPTIONS]
    local name=$1 seconds=$2; shift 2
    mkdir -p "$W/$name" "$W/state"
    docker run --name "$name" --init --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
        --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,exec,nosuid,nodev,size=2g -e JOB_ID="$name" \
        -v "$W:/workspace:ro" -v "$W/$name:/artifacts" -v "$W/state:/state" $I/spt-qa-native:latest \
        fuzz --engine afl --package package --corpus seeds --cores all --state-dir /state --timeout "$seconds" "$@" \
        > "$OUT/$name.json" 2> "$OUT/$name.log" || true
}
watch() { python3.12 "$R/rehearsal/watch.py" "$1" "$2" state "$OUT/watch-$1.jsonl" 2>> "$OUT/watch.err" & }
ended() { say "$1: exit $(docker inspect "$1" --format '{{.State.ExitCode}}, killed for memory: {{.State.OOMKilled}}, from {{.State.StartedAt}} to {{.State.FinishedAt}}')"; }

say "first campaign, to be stopped after $half s"
mkdir -p first second; watch first "$W/stop-first"
fuzz first $((half * 4)) & campaign=$!
sleep $((half / 2))
victim=$(pgrep afl-fuzz | tail -n 1)
say "kill -9 one afl-fuzz of $(pgrep -c afl-fuzz): $(tr '\0' ' ' < "/proc/$victim/cmdline" | cut -c1-300)"
sudo kill -9 "$victim"
for _ in $(seq 60); do echo "$(date -u +%H:%M:%S) $(pgrep -c afl-fuzz)"; sleep 1; done > "$OUT/after-kill.txt" || true
say "after a minute: $(pgrep -c afl-fuzz) processes"
sleep $((half / 2 - 60))
begin=$SECONDS; docker stop -t 60 first > /dev/null; say "docker stop took $((SECONDS - begin)) s"
wait $campaign; ended first; touch stop-first; du -sm state first | tee -a "$OUT/diary.txt"

say "second campaign goes on for $half s"
watch second "$W/stop"
fuzz second "$half" --resume; ended second; du -sm state second | tee -a "$OUT/diary.txt"

say "replay of each crash"
for name in first second; do
crashes=$(find $name -type d -name crashes -path '*evidence*' | head -n 1)
if [ -n "$crashes" ] && [ -n "$(ls -A "$crashes")" ]; then
    mkdir -p replay-$name
    docker run "${limits[@]}" --init --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g -e JOB_ID=replay-$name -v "$W:/workspace:ro" -v "$W/replay-$name:/artifacts" \
        $I/spt-qa-native:latest replay --package package --cases "$crashes" > "$OUT/replay-$name.json" 2> "$OUT/replay-$name.log" || say "replay-$name: exit $?"
fi
done
say "replay of each hang"
for name in first second; do
hangs=$(find $name -type d -name hangs -path '*evidence*' | head -n 1)
if [ -n "$hangs" ] && [ -n "$(ls -A "$hangs")" ]; then
    mkdir -p replay-hangs-$name
    docker run "${limits[@]}" --init --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g -e JOB_ID=replay-hangs-$name -v "$W:/workspace:ro" -v "$W/replay-hangs-$name:/artifacts" \
        $I/spt-qa-native:latest replay --package package --cases "$hangs" > "$OUT/replay-hangs-$name.json" 2> "$OUT/replay-hangs-$name.log" || say "replay-hangs-$name: exit $?"
fi
done
python3.12 "$R/mcp-servers/status.py" > "$OUT/servers-at-the-end.txt" 2>&1 || true
coredumpctl --no-pager list > "$OUT/coredumpctl.txt" 2>&1 || true
touch stop; wait
for one in $(docker ps -aq --filter name=spt-mcp); do
    docker inspect "$one" --format '{{.Name}} restarts {{.RestartCount}}, killed for memory {{.State.OOMKilled}}, {{.State.Health.Status}}' | tee -a "$OUT/diary.txt"
    docker logs "$one" > "$OUT/$(docker inspect "$one" --format '{{slice .Name 1}}').log" 2>&1
done
for name in first second replay-first replay-second replay-hangs-first replay-hangs-second; do if [ -d $name ]; then tar -C "$W" -czf "$OUT/$name.tar.gz" --exclude='*/queue/*' --exclude='*/corpus/*' $name; fi; done
say "done"
