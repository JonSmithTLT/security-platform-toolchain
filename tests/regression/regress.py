#!/usr/bin/env python3
"""The same work for every version of SPT, with the results kept: did a new version lose or change a fact?

  run      give one version the fixed inputs and questions, and store what it says
  compare  put the stored results of two versions side by side
  check    compare one version with all others that are not of a later version
  list     show the stored results

A result is written once and never changed. README.md, next to this file, says how to add a question.
"""

import argparse
import fnmatch
import gzip
import hashlib
import importlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import job  # noqa: E402

FORMAT = "spt.regression/2"
EXPLAINED = HERE / "explained.json"
AREAS = ("images", "build", "fuzz", "bugs", "protocol", "scan", "commands", "source", "search", "reads", "web", "ghidra", "runs")
REGISTRY = "registry.internal/security-platform"
# A difference in time, memory or size counts from this share on, if it is also more than the least.
SHARE = {"seconds": 0.25, "peak_mb": 0.2, "size": 0.1, "runs_per_second": 0.3, "pages": 0.25, "looks": 0.25, "read_for_each_byte": 0.25}
LEAST = {"seconds": 3, "peak_mb": 50, "size": 200_000, "runs_per_second": 100, "pages": 100, "looks": 100, "read_for_each_byte": 0.5}
# These do not depend on the machine.
COUNTS = ("size", "pages", "looks", "read_for_each_byte")


def number_of(version):
    """1.0.0-rc.1 is (1, 0, 0). A name without a number, such as that of a trial, counts as the newest."""
    found = re.match(r"v?(\d+(?:\.\d+)*)", version)
    numbers = [int(part) for part in found[1].split(".")] if found else [10**9]
    return tuple(numbers + [0] * (3 - len(numbers)))


def comes_later(one, other):
    """Is one version later than the other? A trial, such as 2.0-abc1234, has no order among those of its number."""
    if number_of(one) != number_of(other):
        return number_of(one) > number_of(other)
    ends = [re.fullmatch(r"v?[\d.]+(?:-rc\.(\d+))?", version) for version in (one, other)]
    if not all(ends):
        return False
    candidates = [int(end[1]) if end[1] else 10**9 for end in ends]
    return candidates[0] > candidates[1]


def all_right(score):
    """Has a score, for itself, nothing that is missing or wrong? Nothing out of nothing proves nothing."""
    return score[0] == score[1] > 0 if isinstance(score, list) else score == 0


def above(limit):
    """Is a count above its limit, and does the limit count?"""
    return "waits_for" not in limit and limit["count"] > limit["most"]


class Kit:
    """What a part of the test gets: the images, the inputs, a work folder, and where facts go."""

    here, clock = HERE, staticmethod(time.monotonic)

    def __init__(self, args, out, work, private):
        self.args, self.out, self.work, self.keep, self.private = args, out, work, args.keep, private
        self.facts, self.measures, self.scores, self.limits, self.about = {}, {}, {}, {}, {}

    def image(self, name):
        return f"{self.args.registry}/spt-{name}:{self.args.tag}"

    def source(self, name):
        """A program of this version that runs outside the images."""
        path = self.args.source and self.args.source / name
        if not path or not path.exists():
            raise job.Failed(f"--source has to name a checkout of this version, with {name}")
        return path

    def input(self, name):
        """A fixed input. The run stops if it is missing: a question that was not asked must not look like a good answer."""
        path = self.args.inputs / name
        if not path.exists():
            raise job.Failed(f"the input {name} is not in {self.args.inputs}")
        return path

    def has(self, since):
        """Is this version one that has a feature, which came with the version `since`?"""
        return number_of(self.args.version or self.args.tag) >= number_of(since)

    def questions(self, file, prefix=""):
        """The rows of questions/FILE.json that this version can be asked. `since` names the first version with the feature."""
        rows = []
        for row in json.loads((self.here / f"questions/{file}.json").read_text()):
            known = {key: row[key] for key in ("since", "requirement") if key in row}
            if known:
                self.about[f"{prefix}{row['id']}"] = known
            if "since" not in row or self.has(row["since"]):
                rows.append(row)
        return rows

    def _new(self, where, name):
        if name in where:
            raise job.Failed(f"two answers for {name}")

    def fact(self, name, value, revision=1):
        """One small answer. Raise `revision` when the question itself changes, so that old answers are not compared with it."""
        self._new(self.facts, name)
        self.facts[name] = {"revision": revision, "value": value}

    def lines(self, name, lines, extra=None, revision=1):
        """An answer with many parts, one line each. The order does not count."""
        self._new(self.facts, name)
        text = "".join(f"{line}\n" for line in sorted(lines))
        file = f"lines/{re.sub(r'[^A-Za-z0-9._-]+', '-', name)}.txt.gz"
        (self.out / file).parent.mkdir(exist_ok=True)
        if (self.out / file).exists():
            raise job.Failed(f"two answers in {file}")
        # Without a time stamp, equal answers give equal files.
        (self.out / file).write_bytes(gzip.compress(text.encode(), mtime=0))
        self.facts[name] = {"revision": revision, "count": len(lines), "sha256": hashlib.sha256(text.encode()).hexdigest(), "file": file,
                            **({"extra": extra} if extra else {})}

    def gaps(self, name, codes, revision=1):
        """What an answer says may be missing. Only 2.0 and later have codes for it."""
        self.about[f"{name}, gaps"] = {**self.about.get(name, {}), "since": "2.0"}
        self.fact(f"{name}, gaps", sorted(codes), revision)

    def score(self, name, value):
        """How many of the right answers were given, as [given, all], or a count of wrong ones."""
        self._new(self.scores, name)
        self.scores[name] = value

    def measure(self, name, done, size=None, small=False):
        """Seconds and peak memory of a job, and the size of its result."""
        self._new(self.measures, name)
        kept = {key: done[key] for key in (*SHARE.keys() - {"size"},) if done.get(key) is not None}
        self.measures[name] = {**kept, **({"size": size} if size is not None else {}), **({"small": True} if small else {})}

    def limit(self, name, count, most, waits_for=None):
        """The most that a question may read. It is judged by itself, not against an older version. A limit that waits for a repair does not count yet."""
        self._new(self.limits, name)
        self.limits[name] = {"count": count, "most": most, **({"waits_for": waits_for} if waits_for else {})}

    def keep_folder(self, name, folder):
        """Two versions in one folder would get mixed, so a folder that is there already stops the part."""
        shutil.copytree(folder, Path(self.keep) / name)


def machine():
    cpu = re.search(r"model name\s*: (.+)", Path("/proc/cpuinfo").read_text())
    memory = int(re.search(r"MemTotal:\s*(\d+)", Path("/proc/meminfo").read_text())[1])
    server = json.loads(job.docker("info", "--format", "{{json .}}").stdout)
    return {"cpu": cpu[1] if cpu else platform.processor(), "cores": os.cpu_count(), "memory_gb": round(memory / 2**20), "kernel": platform.release(),
            "docker": server["ServerVersion"], "storage": server["Driver"]}


def digests(folder):
    """The checksum of every input, so that two results say whether they had the same."""
    listed = folder / "SHA256SUMS"
    if not listed.exists():
        raise SystemExit(f"{listed} is missing. README.md says how to get the inputs.")
    check = subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=folder, capture_output=True, text=True)
    if check.returncode:
        wrong = check.stdout.splitlines()
        raise SystemExit(f"{len(wrong)} of the inputs in {folder} are not the fixed ones:\n" + "\n".join(wrong[:10]))
    return hashlib.sha256(listed.read_bytes()).hexdigest()


def run(args):
    os.umask(0o022)
    if os.getuid() == 0:
        raise SystemExit("Run this as a normal user who may use Docker.")
    parts = {part: work for area in AREAS if (HERE / f"areas/{area}.py").exists()
             for part, work in importlib.import_module(f"areas.{area}").PARTS.items()}
    unknown = [wanted for wanted in args.only or [] if not fnmatch.filter(parts, wanted)]
    if unknown:
        raise SystemExit(f"No part has the name {' or '.join(unknown)}. There are: {', '.join(parts)}")
    chosen = {part: work for part, work in parts.items() if any(fnmatch.fnmatch(part, wanted) for wanted in args.only or ["*"])
              and (args.private or not part.endswith("-private"))}
    left_out = sorted(parts.keys() - chosen.keys())
    if not chosen:
        raise SystemExit(f"{', '.join(args.only)} needs --private")
    if args.keep and Path(args.keep).exists():
        raise SystemExit(f"{args.keep} is there already. Name a new folder for each run, or two versions get mixed.")
    inputs = {"public": digests(args.inputs), **({"private": digests(args.private)} if args.private else {})}
    out = args.results / args.name
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        out.mkdir()
    except FileExistsError:
        raise SystemExit(f"{out} is there already, and a result is never changed. Choose another name.") from None
    commit = subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    result = {"format": FORMAT, "name": args.name, "version": args.version or args.tag, "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "kit": {"commit": commit or None, "sha256": job.digest("".join(job.digest(path.read_text()) for path in sorted(HERE.rglob("*")) if path.suffix in (".py", ".json", ".sh", ".c")))},
              "inputs": inputs, "machine": machine(), "complete": False, "left_out": left_out, "parts": {}, "facts": {}, "scores": {}, "limits": {}, "measures": {}, "about": {}}
    (out / "result.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    if left_out:
        print(f"Left out: {', '.join(left_out)}", flush=True)
    for part, work in chosen.items():
        begin = time.monotonic()
        print(f"{part} ...", end=" ", flush=True)
        folder = Path(tempfile.mkdtemp(prefix=f"spt-regress-{part}-", dir=args.work))
        kit = Kit(args, out, folder, args.private)
        problem = None
        try:
            work(kit)
        except (job.Failed, KeyError, ValueError, OSError, IndexError, TypeError, AttributeError, subprocess.SubprocessError) as error:
            # The other parts still say something. This one is marked, and compare never calls it equal.
            problem = f"{type(error).__name__}: {error}"[:3000]
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        for key, new in (("facts", kit.facts), ("scores", kit.scores), ("limits", kit.limits), ("measures", kit.measures), ("about", kit.about)):
            for name, value in new.items():
                result[key][f"{part}: {name}"] = value
        result["parts"][part] = {"seconds": round(time.monotonic() - begin, 1), "failed": problem}
        short = "".join(f"\n  not all right: {name}, {told(score)}" for name, score in kit.scores.items() if not all_right(score))
        short += "".join(f"\n  reads too much: {name}, {about['count']:,}, at most {about['most']:,}" for name, about in kit.limits.items() if above(about))
        print(f"{result['parts'][part]['seconds']} s, {len(kit.facts)} answers" + short + (f"\n  FAILED: {problem}" if problem else ""), flush=True)
        # Without its last part, a result says that it is not complete, and compare never passes it.
        result["complete"] = result["parts"].keys() == chosen.keys()
        (out / "result.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    return 1 if any(part["failed"] for part in result["parts"].values()) else 0


def load(folder):
    result = json.loads((folder / "result.json").read_text())
    if result["format"] != FORMAT:
        raise SystemExit(f"{folder} has the format {result['format']}, and this reads {FORMAT}")
    return result


def read_lines(folder, fact):
    return set(gzip.decompress((folder / fact["file"]).read_bytes()).decode().splitlines())


def explanation(rules, name, old, new, lost, added, places):
    """The first entry of explained.json for this question and these versions. It covers no more than it says: lines that went away
    up to its `lost`, new lines up to its `added` if it has one, and a place in a small answer only with the new value in its `now`."""
    for rule in rules:
        if "varies" in rule or lost > rule.get("lost", 0) or added > rule.get("added", added):
            continue
        now = rule.get("now", {})
        if any(place not in now or now[place] != value for place, _, value in places):
            continue
        if fnmatch.fnmatch(name, rule["question"]) and any(fnmatch.fnmatch(old, wanted) for wanted in rule["from"]) \
                and any(fnmatch.fnmatch(new, wanted) for wanted in rule["to"]):
            return rule
    return None


def about_question(result, name):
    """`since` and `requirement` of the question that a fact belongs to. One question can give several facts, such as "ID, record"."""
    about = result.get("about", {})
    return about.get(name) or about.get(name.rpartition(", ")[0]) or {}


def small_changes(old, new, path=""):
    """Where two small answers differ: [(place, old, new)]."""
    if isinstance(old, dict) and isinstance(new, dict):
        return [row for key in sorted(old.keys() | new.keys(), key=str) for row in small_changes(old.get(key), new.get(key), f"{path}.{key}" if path else str(key))]
    return [] if old == new else [(path, old, new)]


def compare(args):
    folders = [args.results / name for name in (args.old, args.new)]
    old, new = map(load, folders)
    rules = json.loads(EXPLAINED.read_text())
    print(f"# {old['name']} against {new['name']}\n")
    if old.get("inputs") != new.get("inputs"):
        print("**The two did not get the same set of inputs.** New questions are fine. Look at a difference twice.\n")
    same = 0
    open_ones, explained, changed, only_new, only_old, not_yet = [], [], [], [], [], []
    failed = {part for result in (old, new) for part, about in result["parts"].items() if about["failed"]}
    for name in sorted(old["facts"].keys() | new["facts"].keys()):
        a, b = old["facts"].get(name), new["facts"].get(name)
        if a is None or b is None:
            since = about_question(new, name).get("since")
            if a is None and since and number_of(old["version"]) < number_of(since):
                not_yet.append(name)
            else:
                (only_new if a is None else only_old).append(name)
        elif a["revision"] != b["revision"]:
            changed.append(name)
        elif a == b or ("sha256" in a and a["sha256"] == b.get("sha256") and a.get("extra") == b.get("extra")):
            same += 1
        else:
            about, lost, added = [], 0, 0
            if "file" in a and "file" in b:
                x, y = read_lines(folders[0], a), read_lines(folders[1], b)
                varies = [re.compile(rule["varies"]) for rule in rules if "varies" in rule and fnmatch.fnmatch(name, rule["question"])]
                for one in varies:
                    p, q = ({line for line in lines if one.search(line)} for lines in (x, y))
                    # Only a line that both have can vary. One that is gone is a loss.
                    if len(p) == len(q):
                        x, y = x - p, y - q
                if x == y and a.get("extra") == b.get("extra"):
                    same += 1
                    continue
                lost, added = len(x - y), len(y - x)
                places = small_changes(a.get("extra"), b.get("extra"))
                about.append(f"{len(x & y)} the same, {len(x - y)} only in the old one, {len(y - x)} only in the new one")
                about += [f"- {line[:args.width]}" for line in sorted(x - y)[:args.show]] + [f"+ {line[:args.width]}" for line in sorted(y - x)[:args.show]]
                about += [f"{place}: {p} -> {q}" for place, p, q in places]
            else:
                places = small_changes(a.get("value"), b.get("value"))
                about += [f"{place}: {json.dumps(p)[:args.width]} -> {json.dumps(q)[:args.width]}" for place, p, q in places[:args.show * 2]]
                if len(places) > args.show * 2:
                    about.append(f"and {len(places) - args.show * 2} more")
            rule = explanation(rules, name, old["version"], new["version"], lost, added, places)
            (explained if rule else open_ones).append((name, about, rule))
    scores, worse, short, gone = [], 0, 0, 0
    for name in sorted(old["scores"].keys() | new["scores"].keys()):
        a, b = old["scores"].get(name), new["scores"].get(name)
        if a is None or name in changed or name.rpartition(", ")[0] in changed:
            # Nothing to compare it with, so it has to be right by itself.
            if b is not None and not all_right(b):
                short += 1
                scores.append((name, a, b, "NOT ALL RIGHT"))
            elif b is None:
                scores.append((name, a, b, "no longer scored"))
        elif b is None:
            gone += 1
            scores.append((name, a, b, "GONE"))
        elif a != b:
            fewer_good = isinstance(a, list) and isinstance(b, list) and b[0] / max(b[1], 1) < a[0] / max(a[1], 1)
            more_wrong = isinstance(a, int) and isinstance(b, int) and b > a
            worse += fewer_good or more_wrong
            scores.append((name, a, b, "WORSE" if fewer_good or more_wrong else ""))
    limits, held = new.get("limits", {}), old.get("limits", {})
    over = {name: limit for name, limit in limits.items() if above(limit)}
    waiting = {name: limit for name, limit in limits.items() if "waits_for" in limit}
    # Also one that waited must not go: a repair takes out what it waits for, and not the limit.
    unwatched = [name for name, limit in held.items() if name not in limits or "waits_for" not in limit and name in waiting]
    unfinished = [result["name"] for result in (old, new) if not result["complete"]]
    left = sum(name in new["scores"] and new["scores"][name] == value for name, value in old["scores"].items())
    like = old["machine"] == new["machine"]
    slower = []
    for name in sorted(old["measures"].keys() & new["measures"].keys()):
        a, b = old["measures"][name], new["measures"][name]
        for key in SHARE:
            if key in a and key in b and (like or key in COUNTS) and not (a.get("small") and key == "seconds") \
                    and abs(b[key] - a[key]) > max(LEAST[key], SHARE[key] * a[key]):
                slower.append((name, key, a[key], b[key]))
    print("| | |\n|---|---|")
    for label, count in (("Answers that are the same", same), ("Different, and nobody said why", len(open_ones)), ("Different, and explained", len(explained)),
                         ("Scores against known right answers that got worse", worse), ("Scores that are new, and not all right", short), ("Scores that only the old one has", gone), ("Scores that are the same", left),
                         ("Counts above their limit", len(over)), ("Limits that are gone, or wait again", len(unwatched)), ("Limits that wait for a repair", len(waiting)),
                         ("Questions about features that the old one did not have yet", len(not_yet)), ("Other questions that only the new one has", len(only_new)), ("**Questions that only the old one has**", len(only_old)),
                         ("Questions that changed, so not compared", len(changed)), ("Parts that failed", len(failed)), ("Runs that did not get to their end", len(unfinished))):
        print(f"| {label} | {count} |")
    for result in (old, new):
        if result["left_out"]:
            print(f"\nNot asked in {result['name']}: {', '.join(result['left_out'])}")
    for name in unfinished:
        print(f"\nNOT COMPLETE: {name}. Run it again under another name.")
    for part in sorted(failed):
        print(f"\nFAILED {part}: {' / '.join(str(result['parts'].get(part, {}).get('failed'))[:600] for result in (old, new))}")
    for title, listed in (("Different, and nobody said why", open_ones), ("Different, and explained", explained)):
        if listed:
            print(f"\n## {title}")
        for name, about, rule in listed:
            proves = about_question(new, name).get("requirement") or about_question(old, name).get("requirement")
            print(f"\n**{name}**" + (f", proves requirement {proves}" if proves else "") + (f": {rule['why']} ({rule['named_in'] or 'NOT IN THE NOTES'}{', requirement ' + rule['requirement'] if rule.get('requirement') else ''})" if rule else ""))
            print("\n".join(f"    {line}" for line in (about if not rule or args.verbose else about[:1])))
    if only_old:
        print("\n## Only in the old one\n\n" + "\n".join(only_old))
    if scores:
        print("\n## Scores against known right answers\n\n| Question | Old | New | |\n|---|---|---|---|")
        for name, a, b, word in scores:
            print(f"| {name} | {told(a)} | {told(b)} | {word} |")
    if over or waiting or unwatched:
        print("\n## Limits for what an answer reads\n\n| Question | Read | At most | |\n|---|---|---|---|")
        for name, limit in {**over, **waiting}.items():
            print(f"| {name} | {limit['count']:,} | {limit['most']:,} | {'waits for: ' + limit['waits_for'] if 'waits_for' in limit else 'ABOVE'} |")
        for name in unwatched:
            print(f"| {name} | | | GONE, OR WAITS AGAIN |")
    print("\n## Time, memory and size\n")
    if not like:
        print("The machines differ, so only sizes and counts are compared.\n")
    if slower:
        print("| Job | | Old | New | |\n|---|---|---|---|---|")
        for name, key, a, b in slower:
            print(f"| {name} | {key} | {a:,} | {b:,} | {(b - a) / a if a else 0:+.0%} |")
    else:
        print("No clear difference.")
    # Only what nobody explained, is not right, got lost or did not run needs a person.
    return 1 if open_ones or worse or short or gone or over or unwatched or only_old or failed or unfinished else 0


def check(args):
    """Compare one version with every other stored result, but not with those of later versions. When they ran does not matter."""
    version = load(args.results / args.new)["version"]
    others = [load(path.parent) | {"name": path.parent.name} for path in args.results.glob("*/result.json") if path.parent.name != args.new]
    older = sorted((number_of(result["version"]), result["started_at"], result["name"]) for result in others if not comes_later(result["version"], version))
    if not older:
        raise SystemExit(f"{args.results} has no other result that {args.new} can be compared with")
    codes = {}
    for *_, args.old in older:
        codes[args.old] = compare(args)
        print()
    print(f"# {args.new} against all others up to its version\n\n| Other one | Result |\n|---|---|")
    for name, code in codes.items():
        print(f"| {name} | {'needs a person' if code else 'nothing open'} |")
    return max(codes.values())


def told(score):
    return "-" if score is None else f"{score[0]:,} of {score[1]:,}" if isinstance(score, list) else f"{score:,}"


def show(args):
    for path in sorted(args.results.glob("*/result.json"), key=lambda path: json.loads(path.read_text())["started_at"]):
        result = load(path.parent)
        bad = [part for part, about in result["parts"].items() if about["failed"]]
        print(f"{result['name']:32} {result['started_at'][:16]}  {len(result['facts'])} answers, {len(result['parts'])} parts" + (f", failed: {', '.join(bad)}" if bad else "")
              + (f", not asked: {', '.join(result['left_out'])}" if result["left_out"] else "") + ("" if result["complete"] else ", NOT COMPLETE"))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--results", type=Path, required=True, help="folder with the stored results, one folder for each")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("run", help="test one version")
    one.add_argument("name", help="name of the result, such as 1.0.0-rc.1")
    one.add_argument("--tag", required=True, help="tag of the images of this version")
    one.add_argument("--version", help="version for explained.json, if it is not the tag")
    one.add_argument("--source", type=Path, help="checkout of this version, for its programs that run outside the images")
    one.add_argument("--registry", default=REGISTRY)
    one.add_argument("--inputs", type=Path, required=True, help="folder with the fixed inputs")
    one.add_argument("--private", type=Path, help="folder with inputs that must not be published")
    one.add_argument("--work", type=Path, help="folder for temporary files. Default: the system's own")
    one.add_argument("--keep", help="folder for the raw exports, to look at a difference")
    one.add_argument("--only", action="append", metavar="PART", help="only these parts, such as 'ghidra-*'. Can be given again")
    two = commands.add_parser("compare", help="compare two stored results")
    two.add_argument("old")
    three = commands.add_parser("check", help="compare a stored result with all others up to its version")
    for command in (two, three):
        command.add_argument("new")
        command.add_argument("--show", type=int, default=6, help="lines of each kind for a difference")
        command.add_argument("--width", type=int, default=260)
        command.add_argument("--verbose", action="store_true", help="show explained differences in full too")
    commands.add_parser("list", help="show what is stored")
    args = parser.parse_args()
    for key in ("results", "inputs", "private", "work", "source"):
        if getattr(args, key, None):
            setattr(args, key, getattr(args, key).resolve())
    return {"run": run, "compare": compare, "check": check, "list": show}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
