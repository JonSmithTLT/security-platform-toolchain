# Names and steps that the rehearsal jobs share. Source it from the repository folder.
set -euo pipefail
R=$PWD; W=$HOME/rehearsal; OUT=$HOME/evidence; I=registry.internal/security-platform
mkdir -p "$W/projects" "$W/exports" "$OUT"
say() { echo "$(date -u +%H:%M:%S) $*" | tee -a "$OUT/diary.txt"; }
timed() {  # NAME COMMAND...: the time and the exit code of a step
    local name=$1 begin=$SECONDS code=0; shift
    say "start $name"
    "$@" > "$OUT/$name.out" 2> "$OUT/$name.err" || code=$?
    say "end $name: exit $code after $((SECONDS - begin)) s"
    return $code
}
source_code() {
    [ -d "$W/projects/FFmpeg" ] || git clone -q --depth 1 -b "$1" https://github.com/FFmpeg/FFmpeg.git "$W/projects/FFmpeg"
    git -C "$W/projects/FFmpeg" log --oneline -1 | tee -a "$OUT/diary.txt"
}
native() { docker run --rm --init --network none --user "$(id -u):$(id -g)" -v "$W:$W" -v "$R:$R:ro" -w "$PWD" $I/spt-native-rocky8:latest build -- "$@"; }
plain_build() {  # The program as a user builds it, with its own command.
    mkdir -p "$W/plain"; cd "$W/plain"
    native bash -c "'$W/projects/FFmpeg/configure' --disable-x86asm --disable-doc --disable-network && make -j$(nproc)"
    cd "$R"
}
limits=(--rm --pull=never --network=none --read-only --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges)
