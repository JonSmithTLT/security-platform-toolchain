"""Are the names of an export's steps true, and does it say what a slow function waits for? Seen from outside of the image.

    python3.12 tests/containers/check_export_steps.py IMAGE

names: exports of a C, a C++ and a stripped program, with the processor time of Ghidra's decompiler in each step. A step in which
the decompiler does more than a tenth of the work must say so, and steps that save, write or check have none of it. With a
decompiler that is slowed down on purpose, only steps that say "decompile" get longer.
tries: one function for each kind of try, each slow in that try alone, one that is slow in SPT's own work, and one that never ends.
count: one slow function in the middle. The count goes on beside it.

It needs Docker on Linux, gcc and g++. slow_decompiler.py stands in for Ghidra's decompiler.
"""

import argparse
import collections
import json
import os
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
DECOMPILER = "/opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile"
TICK = os.sysconf("SC_CLK_TCK")
# heartbeat.json is at most this old. Java writes its part every second, and SPT looks every second.
LATE = 2.2
SLOW = 5
# What each function of `tries` does in the plan, and what must be said of it: the work, which try, and its kind.
GONE = "made up by the test"
PLAN = {
    "try_first": ({"slow": 1}, ("decompile", 1, "first")),
    "try_larger_limits": ({"fail": ["Response buffer size exceeded"], "slow": 2}, ("decompile", 2, "larger_limits")),
    "try_whole_unions": ({"fail": ["x may not be a bitfield"], "slow": 2}, ("decompile", 2, "whole_union_fields")),
    "try_no_syntax_tree": ({"fail": [GONE], "slow": 2}, ("decompile", 2, "no_syntax_tree")),
    # As long as there is no C, all cases of its switch are missing.
    "try_switches": ({"fail": [GONE, GONE], "slow": 3}, ("decompile", 3, "switches")),
    "try_no_types": ({"fail": [GONE, GONE], "slow": 3}, ("decompile", 3, "no_types")),
    "try_unreachable": ({"slow": 2}, ("decompile", 2, "keep_unreachable")),
    "try_giant": ({"slow": 1}, ("decompile", 1, "first_large")),
    # It ends without a result. The rest of its record must stay.
    "try_giant_never": ({"slow": 1, "seconds": 999}, ("decompile", 1, "first_large")),
    "try_never": ({"slow": 1, "seconds": 999}, ("decompile", 1, "first")),
    "try_memory": ({}, ("memory", 1, "first")),
}
LIMIT = 25


def small(count: int) -> str:
    return "int T[64];\n" + "".join(f"int small{n}(int a, int b) {{ int s = a; for (int k = 0; k < b; k++) s += T[(k + {n}) & 63] * {n + 3}; return s; }}\n"
                                    for n in range(count))


def calls(names) -> str:
    return "int main(int c, char **v) { return " + " + ".join(f"{name}(c, {n})" for n, name in enumerate(names)) + "; }\n"


def tries() -> str:
    """A function for each row of PLAN. The pointers of try_memory can all be each other, so SPT needs long to tell where they lead."""
    many = "struct N { struct N *n[16]; int v[16]; }; int try_memory(long from, int b) { struct N *a = (struct N *)from; int s = 0;\n"
    many += "".join(f"struct N *p{n} = a->n[{n}];" for n in range(8)) + "for (int i = 0; i < b; i++) {\n"
    many += "".join(f"if (T[{n & 63}] & {1 << n // 8}) {{ p{n % 8} = p{(n * 7 + n // 8) % 8}; s += p{n % 8}->v[{n // 8}]; p{n % 8}->v[{n // 8 + 1}] = s; }}\n" for n in range(120))
    text = small(150) + many + "} return s; }\n"
    for name in PLAN:
        if name not in ("try_memory", "try_switches", "try_unreachable", "try_giant", "try_giant_never"):
            text += f"int {name}(int a, int b) {{ int s = {len(name)}; for (int i = 0; i < b; i++) {{ if (a > i) {{ s += T[i & 63]; T[i * 3 & 63] = s; }} else s ^= b; }} return s; }}\n"
    text += "int try_switches(int a, int b) { switch (a) {" + "".join(f"case {n}: small{n}(b, {n}); T[{n}] += b; break;" for n in range(9)) + "} return T[b & 63]; }\n"
    text += "const int off = 0; int try_unreachable(int a, int b) { if (*(volatile const int *)&off) {"
    text += "".join(f"T[{n}] += a * {n + 2}; small{n}(b, a);" for n in range(40)) + "} return 0; }\n"
    for name in ("try_giant", "try_giant_never"):
        text += f"int {name}(int a, int b) {{ int s = a;" + "".join(f"T[{n % 64}] = s + {n}; s ^= b + {n * 7919};" for n in range(9000)) + "return s; }\n"
    return text + calls([f"small{n}" for n in range(150)] + list(PLAN))


CPP = """#include <iostream>
#include <map>
#include <regex>
#include <string>
#include <vector>
template <int N> struct Lamp { std::map<std::string, std::vector<int>> rooms; virtual ~Lamp() {}
    virtual int count(const std::string &s) { if (!rooms.count(s)) throw N; rooms[s].push_back(N); int k = 0; for (auto &r : rooms) for (int x : r.second) k += x * N; return k; } };
template <int N> int all(const std::string &s) { Lamp<N> lamp; try { return lamp.count(s) + all<N - 1>(s); } catch (int e) { return e; } }
template <> int all<0>(const std::string &) { return 0; }
int main(int c, char **v) { std::smatch m; std::string s = v[0]; if (std::regex_search(s, m, std::regex("l(a|b)+mp"))) std::cout << m[0]; return all<40>(s); }
"""


def build(work: Path) -> None:
    (work / "tries.c").write_text(tries())
    (work / "count.c").write_text(small(200).replace("int small100(", "int try_first(int a, int b) { return a ^ T[b & 63]; }\nint small100(")
                                  + calls([f"small{n}" for n in range(200)] + ["try_first"]))
    (work / "c.c").write_text(small(900).replace("return s;", "for (int i = 0; i < a; i++) { if (T[i & 31] > s) s ^= T[i & 7] * b; else T[s & 63] -= i; }" * 6 + " return s;")
                              + calls(f"small{n}" for n in range(900)))
    (work / "cpp.cc").write_text(CPP)
    for command in (["gcc", "-g", "-O1", "-fno-inline", "-o", "tries", "tries.c"], ["gcc", "-g", "-O1", "-fno-inline", "-o", "count", "count.c"],
                    ["gcc", "-g", "-O1", "-fno-inline", "-o", "c", "c.c"], ["g++", "-g", "-O0", "-o", "cpp", "cpp.cc"]):
        subprocess.run([*command, "-w"], cwd=work, check=True)
    shutil.copy("/bin/bash", work / "stripped")


def processes(root: int):
    """Each process below this one: its number, name and processor time."""
    children = collections.defaultdict(list)
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            number, _, rest = path.read_text().partition(" (")
        except OSError:
            continue
        name, _, rest = rest.rpartition(") ")
        fields = rest.split()
        children[int(fields[1])].append((int(number), name, (int(fields[11]) + int(fields[12])) / TICK))
    todo, found = [root], []
    while todo:
        below = children[todo.pop()]
        found += below
        todo += [row[0] for row in below]
    return found


class Run:
    """One export, and everything that heartbeat.json said, each with the processor time that was used up to then."""

    def __init__(self, image: str, work: Path, sample: str, name: str, *options: str, plan: dict | None = None):
        out = work / "out" / name
        out.mkdir(parents=True)
        self.name, self.seen, self.exported = name, [], out / "x"
        command = ["docker", "run", "--name", f"spt-steps-{os.getpid()}-{name}", "--rm", "--pull=never", "--read-only", "--network=none", "--cap-drop=ALL",
                   "--tmpfs", "/tmp:rw,exec,size=1g", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{work / sample}:/sample/{sample}:ro,Z", "-v", f"{out}:/artifacts:rw,Z"]
        if plan is not None:
            folder = work / f"decompiler-{name}"
            shutil.copytree(work / "decompiler", folder)
            (folder / "plan.json").write_text(json.dumps(plan))
            command += ["-v", f"{folder}:/decompiler:ro,Z", "-v", f"{folder}/decompile:{DECOMPILER}:ro,Z"]
        with (out / "log").open("w") as log:
            run = subprocess.Popen([*command, image, "export-verbose", f"/sample/{sample}", "--output", "/artifacts/x", "--heartbeat-seconds", "1", *options],
                                   stdout=log, stderr=log)
            root, used, last = 0, collections.Counter(), {}
            while run.poll() is None:
                time.sleep(0.2)
                root = root or int(subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", command[3]], capture_output=True, text=True).stdout or 0)
                for number, process, spent in processes(root) if root else ():
                    used["decompiler" if process.startswith("decompile") else "rest"] += max(0, spent - last.get(number, 0))
                    last[number] = spent
                try:
                    said = json.loads((self.exported / "heartbeat.json").read_bytes())["data"]
                except (OSError, ValueError):
                    continue
                if said["progress"]:
                    self.seen.append((time.monotonic(), dict(used), said["progress"]))
        assert run.returncode == 0, f"{name}: the export failed: {(out / 'log').read_text()[-3000:]}"

    def steps(self) -> dict:
        """For each step its time, its processor time by kind, and its texts. What lies near a change of steps belongs to neither."""
        rows = {}
        key = [f"{said['name']}:{said['detail'] or ''}" if said["name"] in ("analyze", "records") else said["name"] for _, _, said in self.seen]
        change = [self.seen[n][0] for n in range(1, len(key)) if key[n] != key[n - 1]] + [self.seen[-1][0] + LATE]
        for (begin, before, said), (end, after, _), name in zip(self.seen, self.seen[1:], key, strict=False):
            row = rows.setdefault(name, {"seconds": 0, "decompiler": 0, "rest": 0, "texts": set()})
            row["seconds"] += end - begin
            row["texts"].add(said["text"])
            if not any(begin < moment < end + LATE for moment in change):
                for kind in ("decompiler", "rest"):
                    row[kind] += after.get(kind, 0) - before.get(kind, 0)
        return rows


def decompiles(texts) -> bool:
    return all("ecompil" in text for text in texts)


def check_names(run: Run) -> dict:
    rows = run.steps()
    print(f"\n{run.name}\n{'step':58}{'seconds':>8}{'decompiler':>11}{'other':>7}")
    for name, row in rows.items():
        print(f"{name:58}{row['seconds']:8.1f}{row['decompiler']:11.1f}{row['rest']:7.1f}")
    wrong = [f"{run.name}: {name} used the decompiler for {row['decompiler']:.1f} of {row['decompiler'] + row['rest']:.1f} seconds, and said only: {min(row['texts'])}"
             for name, row in rows.items() if row["decompiler"] > 0.5 and row["decompiler"] > (row["decompiler"] + row["rest"]) / 10 and not decompiles(row["texts"])]
    wrong += [f"{run.name}: {name} says that it saves or checks, and used the decompiler for {row['decompiler']:.1f} seconds: {min(row['texts'])}"
              for name, row in rows.items() if row["decompiler"] > 0.1 and min(row["texts"]).lower().startswith(("sav", "writ", "check", "ghidra saves"))]
    assert not wrong, "\n".join(wrong)
    assert rows["records:function"]["decompiler"] > 1, "the decompiler was not seen at work"
    return rows


def check_slowed(usual: dict, slowed: dict) -> None:
    longer = {name for name, row in slowed.items() if name in usual and row["seconds"] > usual[name]["seconds"] * 2 + 3}
    print("longer with a slow decompiler:", ", ".join(sorted(longer)))
    assert "records:function" in longer and all(decompiles(slowed[name]["texts"]) for name in longer), longer


def clock(seconds: int) -> str:
    return f"{seconds // 60}:{seconds % 60:02}"


def check_tries(run: Run) -> None:
    first, last = {}, {}
    for _, _, said in run.seen:
        for item in said.get("slow") or ():
            way = (item["doing"], item["tries"], item["try"])
            first.setdefault((item["name"], way), item)
            last[item["name"]] = item
    for (name, way), item in first.items():
        print(f"{name:20}{way[0]:10}{way[1]} {way[2]:20}seen at {item['elapsed_ms'] / 1000:.1f} s: {item['text']}")
    for name, (_, way) in PLAN.items():
        assert (name, way) in first, f"{name}: {way} was never said, only {[said for of, said in first if of == name]}"
        item = first[name, way]
        assert item["elapsed_ms"] <= (SLOW + LATE) * 1000, f"{name}: said only after {item['elapsed_ms']} ms"
        assert item["text"].startswith(name) and f"SPT gives up at {clock(LIMIT)}" in item["text"] and item["limit_ms"] == LIMIT * 1000, item
    assert {name for name, _ in first} == set(PLAN), first
    records = {}
    for path in (run.exported / "records").glob("function-*.jsonl"):
        records |= {record["name"]: record for record in map(json.loads, path.read_text().splitlines())}
    assert {name for name, record in records.items() if record["status"] == "timed_out"} == {"try_never"}
    giant = records["try_giant_never"]
    assert (giant["status"], giant["decompiled"]["c"], giant["decompiled"]["limit_seconds"]) == ("complete", None, LIMIT) and giant["callers"], "the giant lost its record"
    assert (LIMIT - LATE) * 1000 <= last["try_never"]["elapsed_ms"] <= (LIMIT + 7) * 1000, last["try_never"]


def check_count(run: Run) -> None:
    beside = [said for _, _, said in run.seen if said["name"] == "records" and said["detail"] == "function" and "try_first" in said["text"]]
    assert beside, "the slow function was never named"
    print(f"\ncount beside a slow function: {beside[0]['text']}\n{'':30}{beside[-1]['text']}")
    assert beside[-1]["done"] == beside[-1]["total"] - 1 and beside[-1]["saved"] < beside[-1]["done"] - 50, beside[-1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("image")
    parser.add_argument("--only", choices=("names", "tries", "count"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="spt-steps-") as folder, ThreadPoolExecutor(2) as pool:
        work = Path(folder)
        build(work)
        (work / "decompiler").mkdir()
        shutil.copy(HERE / "slow_decompiler.py", work / "decompiler/decompile")
        (work / "decompiler/decompile").chmod(0o755)
        with (work / "decompiler/decompile.real").open("wb") as real:
            subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none", "--entrypoint", "cat", args.image, DECOMPILER], stdout=real, check=True)
        (work / "decompiler/decompile.real").chmod(0o755)
        plan = {name: {"seconds": SLOW + 3} | rule for name, (rule, _) in PLAN.items() if rule}
        # Two at a time, each on two cores.
        def start(sample, name, *options, **more):
            return pool.submit(Run, args.image, work, sample, name, *options, **more)
        runs = {}
        if args.only in (None, "tries"):
            runs["tries"] = start("tries", "tries", "--cores", "4", "--function-seconds", str(LIMIT), plan={"functions": plan})
        if args.only in (None, "count"):
            runs["count"] = start("count", "count", "--cores", "2", plan={"functions": {"try_first": {"slow": 1, "seconds": SLOW + 6}}})
        if args.only in (None, "names"):
            for sample in ("c", "cpp", "stripped"):
                runs[sample] = start(sample, sample, "--cores", "2")
            runs["slowed"] = start("c", "slowed", "--cores", "2", plan={"each": 0.05})
        wrong = []
        usual = {}
        for name, run in runs.items():
            try:
                done = run.result()
                if name in ("tries", "count"):
                    (check_tries if name == "tries" else check_count)(done)
                else:
                    usual[name] = check_names(done)
                    if name == "slowed" and "c" in usual:
                        check_slowed(usual["c"], usual[name])
            except AssertionError as error:
                wrong.append(f"{name}: {error}")
        if wrong:
            raise SystemExit("\n" + "\n".join(wrong))


if __name__ == "__main__":
    main()
