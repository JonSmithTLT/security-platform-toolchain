"""Make the invented project "tidewatch" as people really have it on their disk, and write down what is right about it.

    python3.12 make_workplace.py FOLDER [--small]

FOLDER gets three things:

- code/       the folder with the checkouts: tidewatch, a worktree of it, and a small second project
- origins/    the repositories that they were cloned from
- facts.json  the places that a question about them has to find. SPT never sees this file.

Every name and every line is made up here, and the same on each run. --small leaves out most of the bulk, for the tests."""

import argparse
import json
import os
import random
import shutil
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path


AREAS = ("ingest", "alarm", "archive", "buoy", "chart", "codec", "config", "drift", "export", "gauge", "history", "journal",
         "link", "metric", "moon", "notify", "queue", "report", "route", "salinity", "session", "storage", "sync", "wind")
WORDS = ("level", "sample", "window", "offset", "slot", "marker", "span", "batch", "depth", "phase", "limit", "score",
         "entry", "group", "frame", "point")
VERBS = ("collect", "adjust", "merge", "rank", "scan", "fold", "check", "shift", "split", "settle", "count", "trim")
AUTHOR = {"GIT_AUTHOR_NAME": "Mira Holt", "GIT_AUTHOR_EMAIL": "mira@tidewatch.example", "GIT_COMMITTER_NAME": "Mira Holt",
          "GIT_COMMITTER_EMAIL": "mira@tidewatch.example", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}

FRAME_H = """#ifndef TIDEWATCH_FRAME_H
#define TIDEWATCH_FRAME_H
#include <stddef.h>
#include <stdint.h>

/* One frame of a buoy: "TDW2", version, kind, length, checksum of the body, body. */
#define FRAME_HEAD 12u
#define FRAME_BODY_MAX 4096u

struct ingest_stats {
    uint32_t good_frames;
    uint32_t rejected_frames;
    uint32_t last_kind;
};

struct gauge_note {
    char text[32];
    uint32_t used;
};

int frame_accept(const uint8_t *data, size_t size, struct ingest_stats *stats);
int frame_apply(uint8_t kind, const uint8_t *body, size_t size, struct gauge_note *note);
#endif
"""

FRAME_C = """#include "frame.h"

#include <brine.h>
#include <string.h>

static uint32_t read_u32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

int frame_accept(const uint8_t *data, size_t size, struct ingest_stats *stats)
{
    size_t length;

    if (size < FRAME_HEAD || memcmp(data, "TDW2", 4) != 0 || data[4] != 2) {
        stats->rejected_frames++;
        return -1;
    }
    length = (size_t)data[6] << 8 | data[7];
    if (length > FRAME_BODY_MAX || size - FRAME_HEAD < length) {
        stats->rejected_frames++;
        return -1;
    }
#ifndef TIDEWATCH_ANY_CHECKSUM /* for fuzzing: a changed frame would never have the right one */
    if (brine_checksum(data + FRAME_HEAD, length) != read_u32(data + 8)) {
        stats->rejected_frames++;
        return -1;
    }
#endif
    stats->good_frames++;
    stats->last_kind = data[5];
    return (int)length;
}

int frame_apply(uint8_t kind, const uint8_t *body, size_t size, struct gauge_note *note)
{
    switch (kind) {
    case 1:
        note->used = 0;
        return 0;
    case 7:
        memcpy(note->text, body, size);
        note->used = (uint32_t)size;
        return 0;
    default:
        return kelp_known_kind(kind) ? 0 : -1;
    }
}
"""

LIMITS_C = """#include "alarm_limits.h"

/* The water level, in centimetres above the mark, at which an alarm starts. */
int alarm_high_limit(int harbour)
{
    if (harbour == 3) {
        return 25;
    }
    return 40;
}
"""

QUIET = """
/* Between 22 and 6 o'clock only a level far above the limit wakes somebody. */
int quiet_hours_suppress(int hour, int level, int harbour)
{
    if (hour >= 22 || hour < 6) {
        return level < alarm_high_limit(harbour) + 30;
    }
    return 0;
}
"""

DRIFT = """
/* Not committed yet: a sensor that drifts more than this is left out. */
int drift_guard_apply(int measured, int expected)
{
    int difference = measured > expected ? measured - expected : expected - measured;

    return difference > 17 ? expected : measured;
}
"""

REPLAY_C = """#include "ingest/frame.h"

#include <stdio.h>

int main(int argc, char **argv)
{
    static uint8_t data[8192];
    struct ingest_stats stats = {0, 0, 0};
    struct gauge_note note = {{0}, 0};
    size_t size;
    FILE *in;
    int length;

    if (argc != 2 || (in = fopen(argv[1], "rb")) == NULL) {
        fprintf(stderr, "usage: tidereplay FILE\\n");
        return 2;
    }
    size = fread(data, 1, sizeof data, in);
    fclose(in);
    length = frame_accept(data, size, &stats);
    if (length < 0) {
        puts("rejected");
        return 1;
    }
    printf("kind %u, result %d\\n", stats.last_kind, frame_apply(data[5], data + FRAME_HEAD, (size_t)length, &note));
    return 0;
}
"""

LINK_C = """#include "ingest/frame.h"

#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* A buoy sends frames, and gets a line back for each one. */
static void serve(int buoy)
{
    static uint8_t data[8192];
    static struct ingest_stats stats;
    struct gauge_note note = {{0}, 0};
    const char *answer;
    ssize_t size;
    int length;

    while ((size = recv(buoy, data, sizeof data, 0)) > 0) {
        length = frame_accept(data, (size_t)size, &stats);
        answer = length >= 0 && frame_apply(data[5], data + FRAME_HEAD, (size_t)length, &note) == 0 ? "TAKEN\\n" : "REJECTED\\n";
        if (send(buoy, answer, strlen(answer), 0) < 0) {
            break;
        }
    }
}

int main(void)
{
    struct sockaddr_in here = {.sin_family = AF_INET, .sin_port = htons(7400), .sin_addr.s_addr = htonl(INADDR_ANY)};
    int door = socket(AF_INET, SOCK_STREAM, 0), yes = 1, buoy;

    signal(SIGPIPE, SIG_IGN);
    setsockopt(door, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(door, (struct sockaddr *)&here, sizeof here) != 0 || listen(door, 16) != 0) {
        perror("tidelink");
        return 1;
    }
    while ((buoy = accept(door, NULL, NULL)) >= 0) {
        serve(buoy);
        close(buoy);
    }
    return 1;
}
"""

GATE_CC = """#include <cstdio>
#include <map>
#include <string>
#include <vector>

extern "C" int alarm_high_limit(int harbour);

namespace tidegate {
class Gate {
public:
    explicit Gate(std::string name) : name_(std::move(name)) {}
    void add(int level) { levels_.push_back(level); }
    int above(int harbour) const
    {
        int count = 0;
        for (int level : levels_) {
            if (level > alarm_high_limit(harbour)) {
                ++count;
            }
        }
        return count;
    }
    const std::string &name() const { return name_; }

private:
    std::string name_;
    std::vector<int> levels_;
};
}

int main()
{
    std::map<int, tidegate::Gate> gates;
    gates.emplace(3, tidegate::Gate("north pier"));
    gates.at(3).add(31);
    gates.at(3).add(12);
    std::printf("%s: %d above the limit\\n", gates.at(3).name().c_str(), gates.at(3).above(3));
    return 0;
}
"""

CMAKE = """cmake_minimum_required(VERSION 3.20)
project(tidewatch C CXX)

# Our own builds of these two libraries are in the image that everyone builds in. They are never built here.
set(HARBOUR /opt/harbour CACHE PATH "Folder with our own libraries")
find_library(BRINE brine PATHS ${HARBOUR}/lib NO_DEFAULT_PATH)
find_library(KELP kelp PATHS ${HARBOUR}/lib NO_DEFAULT_PATH)
if(NOT BRINE OR NOT KELP)
  message(FATAL_ERROR "brine and kelp are not in ${HARBOUR}/lib. Build in the image harbour/build, see docs/build.md")
endif()
find_path(LEDGER_INCLUDE ledger.h PATHS /usr/include/harbour-ledger)
if(NOT LEDGER_INCLUDE)
  message(FATAL_ERROR "ledger.h is missing: install harbour-ledger-devel from the company's packages")
endif()

file(GLOB AREA_SOURCES src/*/*.c)
add_library(tide STATIC ${AREA_SOURCES})
target_include_directories(tide PUBLIC src ${HARBOUR}/include ${LEDGER_INCLUDE})
target_link_libraries(tide PUBLIC ${BRINE} ${KELP})
add_executable(tided apps/tided.c)
target_link_libraries(tided tide)
add_executable(tidereplay apps/tidereplay.c)
target_link_libraries(tidereplay tide)
add_executable(tidelink apps/tidelink.c)
target_link_libraries(tidelink tide)
add_executable(tidegate apps/tidegate.cc)
target_link_libraries(tidegate tide)
"""


def git(folder, *words, **more):
    # The same date for every commit, so that the commits have the same numbers on each run.
    when = {name: "2026-03-02T09:00:00+0000" for name in ("GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE")}
    return subprocess.run(["git", "-C", str(folder), "-c", "protocol.file.allow=always", *words], check=True, text=True,
                          capture_output=True, env=os.environ | AUTHOR | when, **more).stdout.strip()


def put(folder, name, text):
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return path


def commit(folder, message):
    git(folder, "add", "-A")
    git(folder, "commit", "-q", "-m", message)
    return git(folder, "rev-parse", "HEAD")


def area_file(luck, area, number, functions):
    """One source file with ordinary functions that call each other."""
    lines = [f'#include "{area}/{area}.h"', "", "#include <string.h>", ""]
    names = []
    for index in range(functions):
        verb, word, other = luck.choice(VERBS), luck.choice(WORDS), luck.choice(WORDS)
        name = f"{area}_{verb}_{word}_{number}_{index}"
        call = f"    total += {names[-1]}(state, {luck.randrange(9)});" if names and luck.random() < .6 else "    total += value;"
        lines += [f"int {name}(struct {area}_state *state, int value)", "{", f"    int total = {luck.randrange(100)};", "    size_t i;",
                  "", "    if (state == NULL) {", "        return -1;", "    }", f"    for (i = 0; i < {luck.randrange(4, 32)}; i++) {{",
                  f"        total ^= (int)(state->{word}[i % 8] + (uint32_t)value * {luck.randrange(3, 99)}u);", "    }",
                  f"    state->{other}[value & 7] = (uint32_t)total;", call, "    return total;", "}", ""]
        names.append(name)
    return "\n".join(lines), names


def bulk(repo, luck, small):
    """What makes the few lines that matter hard to find."""
    files, functions = (1, 3) if small else (12, 18)
    entries = []
    for area in AREAS:
        head = [f"#ifndef TIDEWATCH_{area.upper()}_H", f"#define TIDEWATCH_{area.upper()}_H", "#include <stddef.h>", "#include <stdint.h>",
                "", f"struct {area}_state {{", *(f"    uint32_t {word}[8];" for word in WORDS), "};", ""]
        for number in range(files):
            text, names = area_file(luck, area, number, functions)
            put(repo, f"src/{area}/{area}_{number}.c", text)
            head += [f"int {name}(struct {area}_state *state, int value);" for name in names]
            entries.append((area, names[-1]))
        put(repo, f"src/{area}/{area}.h", "\n".join([*head, "#endif", ""]))
    calls = "\n".join(f"    {{\n        static struct {area}_state state;\n        sum += {name}(&state, argc);\n    }}" for area, name in entries)
    includes = "\n".join(f'#include "{area}/{area}.h"' for area in AREAS)
    put(repo, "apps/tided.c", f"""#include "alarm/alarm_limits.h"
#include "ingest/frame.h"
{includes}

#include <ledger.h>
#include <stdio.h>

int main(int argc, char **argv)
{{
    long sum = LEDGER_START;

{calls}
    printf("%s %ld %d\\n", argv[0], sum, alarm_high_limit(argc));
    return 0;
}}
""")
    for number in range(20 if small else 700):
        area = luck.choice(AREAS)
        put(repo, f"tests/unit/{area}/test_{area}_{number}.c", f"""#include "ingest/frame.h"
#include "test.h"

/* The counter rejected_frames has to grow with each frame that is not accepted. */
void test_{area}_{number}(void)
{{
    struct ingest_stats stats = {{0, 0, 0}};

    frame_accept(sample_{number}, sizeof sample_{number}, &stats);
    CHECK_EQUAL(stats.rejected_frames, {luck.randrange(4)});
    CHECK_EQUAL(alarm_high_limit({luck.randrange(9)}), 40);
}}
""")
    for number in range(8 if small else 220):
        area = luck.choice(AREAS)
        put(repo, f"docs/{area}/note-{number}.md", f"# {area.title()} note {number}\n\nWhen `rejected_frames` grows, look at the {area} first. "
            f"The {luck.choice(WORDS)} of the {area} is set to {luck.randrange(500)}.\n\n" + "".join(
                f"- {luck.choice(VERBS).title()} the {luck.choice(WORDS)} before the {luck.choice(WORDS)}.\n" for _ in range(12)))
    for number in range(4 if small else 60):
        put(repo, f"pipelines/stage-{number}.yml", f"stage-{number}:\n  image: harbour/build:7\n  script:\n    - ./ci/run.sh {luck.choice(AREAS)}\n"
            f"    - ./ci/expect.sh rejected_frames {luck.randrange(9)}\n    - ./ci/expect.sh alarm_high_limit 40\n")


def frame(kind, body):
    """A frame that the program accepts. The checksum is that of brine, in machine/harbour/brine.c."""
    total = 0x7D
    for byte in body:
        total = (total * 31 + byte) & 0xFFFFFFFF
    return b"TDW2" + bytes((2, kind)) + struct.pack(">HI", len(body), total) + body


def odd_things(repo, luck, small):
    """What makes a program stumble that was only tried on tidy projects."""
    put(repo, "docs/Field notes/Sensor list (old).md", "# Sensor list\n\nThe sensor on the north pier is called Möwe 7.\n")
    put(repo, "src/legacy/gauge_names.txt", "K\xfcste\nM\xf6we\nS\xfcdkai\n".encode("latin-1"))
    put(repo, "src/legacy/old_table.h", b"/* Tabelle f\xfcr die K\xfcste */\r\nstatic const int old_table[] = {1, 2, 3};\r\n")
    put(repo, "captures/spring.tdw", "version https://git-lfs.github.com/spec/v1\n"
        "oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 734003200\n")
    os.symlink("/srv/harbour/shared-docs", repo / "docs/shared")
    for number, text in enumerate((b"hello", b"TDW1 old format", b"{\"level\": 12}", b"\0" * 40)):
        put(repo, f"seeds/quick/{number}.bin", text)
    put(repo, "seeds/real/start.tdw", frame(1, b"\x00\x10"))
    put(repo, "seeds/real/note.tdw", frame(7, b"north pier ok"))


def leftovers(repo, luck, small):
    """What Git does not know. The secret comes late in the alphabet, after everything that can stop a scan."""
    size = 2 if small else 400
    folder = repo / "captures"
    with zipfile.ZipFile(folder / "season-2019.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
        # ZipInfo has the same date on each run.
        for number in range(size):
            archive.writestr(zipfile.ZipInfo(f"2019/day-{number:03}.tdw"), luck.randbytes(1 << 20))
        # Names like these are common, and some programs take them for archives.
        archive.writestr(zipfile.ZipInfo("2019/viewer/main.browser.js"), "export const start = 1;\n")
        archive.writestr(zipfile.ZipInfo("2019/readme.zip.txt"), "Unpack season-2019.zip first.\n")
    whole = (folder / "season-2019.zip").read_bytes()[:300000]
    (folder / "season-2018.zip").write_bytes(whole)  # A copy that ended in the middle.
    token = "ghp_" + "".join(luck.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789") for _ in range(36))
    put(repo, "tools/upload.conf", f"server = depot.tidewatch.example\ntoken = {token}\n")
    put(repo, "requirements.txt", "requests==2.31.0\n")
    put(repo, "build-local/CMakeCache.txt", "# left from a build\n")


def line_of(path, text):
    for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if text in line:
            return number
    raise ValueError(f"{text} is not in {path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--small", action="store_true")
    args = parser.parse_args()
    folder = args.folder.resolve()
    if folder.exists() and any(folder.iterdir()):
        parser.error(f"{folder} is not empty")
    luck = random.Random(2019)
    seed, code, origins = folder / "seed", folder / "code", folder / "origins"

    pebble = seed / "pebble"
    put(pebble, "pebble.h", "int pebble_weigh(int stones);\n")
    put(pebble, "pebble.c", '#include "pebble.h"\n\nint pebble_weigh(int stones)\n{\n    return stones * 12;\n}\n')
    git(pebble, "init", "-q", "-b", "main")
    commit(pebble, "Weigh stones")
    origins.mkdir()
    git(seed, "clone", "-q", "--bare", str(pebble), str(origins / "pebble.git"))

    repo = seed / "tidewatch"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "develop")
    bulk(repo, luck, args.small)
    put(repo, "src/ingest/frame.h", FRAME_H)
    put(repo, "src/ingest/frame.c", '#include <kelp.h>\n' + FRAME_C)
    put(repo, "src/alarm/alarm_limits.h", "int alarm_high_limit(int harbour);\n")
    put(repo, "src/alarm/alarm_limits.c", LIMITS_C)
    put(repo, "apps/tidereplay.c", REPLAY_C)
    put(repo, "apps/tidelink.c", LINK_C)
    put(repo, "apps/tidegate.cc", GATE_CC)
    put(repo, "CMakeLists.txt", CMAKE)
    put(repo, "README.md", "# tidewatch\n\nCollects what the buoys send, and raises an alarm when the water is high.\n")
    put(repo, "docs/build.md", "# Build\n\nBuild in the image `harbour/build:7`. It has our own `brine` and `kelp` in `/opt/harbour`,\n"
        "and `harbour-ledger-devel` from the company's packages:\n\n    cmake -S . -B build && cmake --build build -j\n")
    put(repo, ".gitignore", "build*/\n*.zip\n/tools/\n")
    odd_things(repo, luck, args.small)
    git(repo, "submodule", "--quiet", "add", str(origins / "pebble.git"), "third_party/pebble")
    git(repo, "config", "-f", ".gitmodules", "submodule.third_party/pebble.url", "../pebble.git")
    base = commit(repo, "Collect frames and raise alarms")

    git(repo, "switch", "-q", "-c", "fix/frame-length")
    path = repo / "src/ingest/frame.c"
    path.write_text(path.read_text().replace("        memcpy(note->text, body, size);", "        if (size > sizeof note->text) {\n"
                    "            return -1;\n        }\n        memcpy(note->text, body, size);"))
    fixed = commit(repo, "Refuse a note that is too long")
    git(repo, "switch", "-q", "develop")
    git(repo, "switch", "-q", "-c", "feature/quiet-hours")
    path = repo / "src/alarm/alarm_limits.c"
    path.write_text(path.read_text().replace("return 40;", "return 55;") + QUIET)
    put(repo, "src/alarm/alarm_limits.h", "int alarm_high_limit(int harbour);\nint quiet_hours_suppress(int hour, int level, int harbour);\n")
    quiet = commit(repo, "Let people sleep when the water is only a little high")
    git(repo, "switch", "-q", "develop")
    git(seed, "clone", "-q", "--bare", str(repo), str(origins / "tidewatch.git"))

    code.mkdir()
    git(code, "clone", "-q", "--recurse-submodules", str(origins / "tidewatch.git"), "tidewatch")
    work = code / "tidewatch"
    git(work, "worktree", "add", "-q", "--track", "-b", "fix/frame-length", str(code / "tidewatch-frame-length"), "origin/fix/frame-length")
    git(work, "branch", "-q", "--track", "feature/quiet-hours", "origin/feature/quiet-hours")
    limits = git(work, "show", "feature/quiet-hours:src/alarm/alarm_limits.c").splitlines()
    path = work / "src/drift/drift_0.c"
    path.write_text(path.read_text() + DRIFT)
    put(work, "src/alarm/storm_table.c", "/* A new file that Git does not know yet. */\nconst int storm_table_steps[] = {5, 9, 14, 22};\n")
    leftovers(work, luck, args.small)
    git(code, "clone", "-q", str(origins / "pebble.git"), "pebble")

    facts = {
        "commits": {"develop": base, "fix/frame-length": fixed, "feature/quiet-hours": quiet},
        "counted": {"file": "src/ingest/frame.c", "lines": [
            number for number, text in enumerate((work / "src/ingest/frame.c").read_text().splitlines(), 1) if "rejected_frames++" in text]},
        "on_a_branch": {"file": "src/alarm/alarm_limits.c", "line": 1 + next(
            number for number, text in enumerate(limits) if text.startswith("int quiet_hours_suppress("))},
        "not_committed": {"file": "src/drift/drift_0.c", "line": line_of(path, "int drift_guard_apply(")},
        "secret": {"file": "tools/upload.conf", "line": 2},
        "archives": ["captures/season-2018.zip", "captures/season-2019.zip"],
        "crash": {"file": "src/ingest/frame.c", "line": line_of(work / "src/ingest/frame.c", "memcpy(note->text"), "function": "frame_apply"},
    }
    (folder / "facts.json").write_text(json.dumps(facts, indent=2) + "\n")
    shutil.rmtree(seed)
    print(f"{sum(1 for _ in work.rglob('*'))} files and folders in {work}")


if __name__ == "__main__":
    main()
