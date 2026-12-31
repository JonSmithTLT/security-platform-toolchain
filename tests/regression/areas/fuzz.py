"""Native fuzzing. Finding is luck, so versions are compared on one fixed set of crashes: does each come back, and which are the same bug?"""

import json
import shutil
from collections import Counter

import job

IMAGE = "qa-native"
ROOM = ["--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1g", "-e", "JOB_ID=regression"]
# The seven planted bugs of campaign_bugs.h that crash with AddressSanitizer, and its endless loop.
PLANTED = {"HOF": "spt_heap_overflow", "UAF": "spt_use_after_free", "SBO": "spt_stack_overflow", "DFR": "spt_double_free",
           "NUL": "spt_null_write", "DIV": "spt_divide_by_zero", "ABR": "spt_abort"}


def replay(kit, name, target, cases, mounts, *options):
    """Every case once. One line for each says how it ended and which bug it is."""
    out = kit.work / f"replay-{name}"
    out.mkdir()
    done = job.run(kit.image(IMAGE), "replay", *target, "--cases", cases, *options, codes=(0, 1), mounts=[*mounts, (out, "/artifacts")], options=ROOM)
    kit.measure(f"replay {name}", done, size=job.size_of(out))
    told = json.loads((out / "results/replay-runner/normalized/replay-result.json").read_text())
    rows = {}
    for row in told["results"]:
        key = row.get("crash_key") or {}
        first = (row.get("reports") or [{}])[0]
        rows[row["input"].rsplit("/", 1)[-1]] = {
            "status": row["status"], "kind": key.get("kind") or first.get("crash_type"), "bug": key.get("value"),
            "place": first.get("source_location"), "stack": (key.get("stacks") or [None])[0], "comparison": row["comparison"]}
    counts = {key: told[key] for key in ("case_count", "not_reproduced_count", "reproduced_count", "timeout_count", "environment_error_count", "comparison_counts")}
    return done["code"], counts, rows


def store(kit, name, code, counts, rows):
    kit.fact(f"{name}/counts", {"exit_code": code, **counts})
    kit.lines(f"{name}/cases", {f"{case} {row['status']} {row['kind']} at {row['place']} in {row['stack']}" for case, row in rows.items()})
    # The number of a bug can change with the rules for it. Which cases belong together is the fact.
    groups = {}
    for case, row in rows.items():
        if row["bug"]:
            groups.setdefault(row["bug"], []).append(case)
    kit.lines(f"{name}/same-bug", {f"{min(cases)} and {len(cases) - 1} more: {job.digest(' '.join(sorted(cases)))}" for cases in groups.values()})
    return groups


def planted(kit):
    built = kit.work / "built"
    built.mkdir()
    source = (kit.input("fuzz"), "/source:ro")
    script = """set -e
flags="-g -O1 -fno-delete-null-pointer-checks"
AFL_USE_ASAN=1 afl-gcc-fast $flags /source/campaign_file.c -o /built/asan
AFL_USE_ASAN=1 afl-gcc-fast $flags -DSPT_FIXED /source/campaign_file.c -o /built/fixed
AFL_USE_ASAN=1 afl-gcc-fast $flags -fsanitize=fuzzer /source/campaign_libfuzzer.c -o /built/afl
clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all /source/campaign_libfuzzer.c -o /built/libfuzzer
AFL_USE_ASAN=1 afl-gcc-fast $flags -DSPT_FIXED -fsanitize=fuzzer /source/campaign_libfuzzer.c -o /built/afl-fixed
clang -g -O1 -DSPT_FIXED -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all /source/campaign_libfuzzer.c -o /built/libfuzzer-fixed
for case in /source/planted/*; do
    rm -f /tmp/map
    # The numbers of the edges are drawn at each build. How many there are does not depend on it.
    afl-showmap -q -t 1000 -m none -o /tmp/map -- /built/fixed "$case" > /dev/null 2>&1 || true
    echo "edges ${case##*/} $(wc -l < /tmp/map)"
done"""
    done = job.bash(kit.image(IMAGE), script, mounts=[source, (built, "/built")], options=ROOM)
    kit.lines("edges", {line for line in done["out"].splitlines() if line.startswith("edges ")})
    mounts = [(kit.input("fuzz"), "/workspace:ro"), (built, "/built:ro")]
    code, counts, rows = replay(kit, "planted", ["--target", "/built/asan"], "planted", mounts, "--timeout", "3")
    groups = store(kit, "planted", code, counts, rows)
    kit.score("planted/crashes with the right function", [sum(function in json.dumps(rows[case]["stack"]) for case, function in PLANTED.items()), len(PLANTED)])
    kit.score("planted/bugs told apart", [len(groups), len(PLANTED)])
    code, counts, _ = replay(kit, "fixed", ["--target", "/built/fixed"], "planted", mounts, "--timeout", "3")
    kit.fact("fixed/counts", {"exit_code": code, **counts})
    return mounts


def campaigns(kit, mounts):
    """Short campaigns from seeds one byte away from each bug. Every run finds them, so this is no luck."""
    for engine, target in (("afl", "/built/afl"), ("libfuzzer", "/built/libfuzzer")):
        out = kit.work / f"fuzz-{engine}"
        out.mkdir()
        done = job.run(kit.image(IMAGE), "fuzz", "--engine", engine, "--target", target, "--corpus", "near", "--timeout", "25", "--cores", "2",
                       codes=(0, 1), mounts=[*mounts, (out, "/artifacts")], options=ROOM)
        folder = out / "results/fuzzing"
        found = {path.read_bytes()[:3].decode("latin-1") for path in (folder / "evidence/crashes").glob("*") if path.is_file()}
        kit.score(f"campaign/{engine} finds", [len(found & PLANTED.keys()), len(PLANTED)])
        kit.score(f"campaign/{engine} calls something else a crash", len(found - PLANTED.keys()))
        kit.measure(f"campaign {engine}", done, size=job.size_of(out))


def speed(kit, mounts):
    """Runs in a second on a target without a bug. With crashes, the speed depends on how many were found. The best of three counts."""
    for engine in ("afl", "libfuzzer"):
        best = 0
        for number in range(3):
            out = kit.work / f"speed-{engine}-{number}"
            out.mkdir()
            job.run(kit.image(IMAGE), "fuzz", "--engine", engine, "--target", f"/built/{engine}-fixed", "--corpus", "planted", "--timeout", "12", "--cores", "1",
                    codes=(0, 1), mounts=[*mounts, (out, "/artifacts")], options=ROOM)
            told = json.loads((out / "results/fuzzing/normalized/fuzz-campaign.json").read_text())
            best = max(best, round((told.get("exec_count") or 0) / 12))
        kit.measure(f"speed {engine}", {"runs_per_second": best})


def nowhere(kit):
    """A program that rejects every input: the campaign has to say that it gets almost nowhere. Of a program with nothing behind the check it must not."""
    folder = kit.work / "nowhere"
    (folder / "seeds").mkdir(parents=True)
    (folder / "seeds/one").write_bytes(bytes(range(32)))
    shutil.copy(kit.here / "questions/first-check.c", folder)
    job.bash(kit.image(IMAGE), "for behind in 0 1; do afl-gcc-fast -g -O1 -DBEHIND=$behind /work/first-check.c -o /work/behind-$behind; done",
             mounts=[(folder, "/work")], options=ROOM)
    for behind, name in ((1, "large program"), (0, "tiny program")):
        out = folder / f"out-{behind}"
        out.mkdir()
        job.run(kit.image(IMAGE), "fuzz", "--engine", "afl", "--target", f"/workspace/behind-{behind}", "--corpus", "seeds", "--cores", "1",
                "--max-runs", "12000", "--timeout", "300",  # by runs, because a slow machine needs longer for them
                mounts=[(folder, "/workspace:ro"), (out, "/artifacts")], options=ROOM)
        # Where a site reads how a job is doing. The last state stays when the job has ended.
        said = job.answer((out / "heartbeat.json").read_text())["data"].get("few_edges")
        kit.fact(f"gets nowhere/{name}", {"few_edges": said})
        kit.score(f"gets nowhere/{name}", [int(said is bool(behind)), 1])


def fuzz(kit):
    mounts = planted(kit)
    campaigns(kit, mounts)
    nowhere(kit)
    speed(kit, mounts)


def saved(kit):
    """Saved crashes of a program of your own. Each folder has a fuzz package, the saved inputs and what is known about them."""
    folders = sorted(path.parent for path in kit.private.glob("*/case.json")) if kit.private else []
    if not folders:
        raise job.Failed("--private has to name a folder with saved crashes of your own")
    for folder in folders:
        about = json.loads((folder / "case.json").read_text())
        target = ["--package", "fuzz-package", *(f"--target-arg={word}" for word in about["arguments"])]
        done = job.bash(kit.image(IMAGE), """export LD_LIBRARY_PATH=/workspace/fuzz-package/lib
afl-showmap -q -C -t 5000 -m none -i /workspace/seeds -o /tmp/map -- /workspace/fuzz-package/bin/* "$@" @@ > /tmp/said 2>&1 || true
wc -l < /tmp/map""", "job", *about["arguments"], mounts=[(folder, "/workspace:ro")], options=ROOM)
        kit.fact(f"{folder.name}/edges of the seeds", int(done["out"]))
        kit.measure(f"{folder.name}, seeds", done)
        for cases in ("crashes", "hangs"):
            # Enough time for each input also on a slow or busy machine. Otherwise the clock decides what is a hang.
            code, counts, rows = replay(kit, f"{folder.name}-{cases}", target, cases, [(folder, "/workspace:ro")], "--timeout", "2m")
            groups = store(kit, f"{folder.name}/{cases}", code, counts, rows)
            if cases == "crashes":
                kit.score(f"{folder.name}/come back", [counts["reproduced_count"], about["right"]["crashes"]])
                kit.fact(f"{folder.name}/different bugs", {"bugs": len(groups), "kinds": Counter(row["kind"] for row in rows.values())})


PARTS = {"fuzz": fuzz, "fuzz-private": saved}
