"""Compare the file job components of this commit with those of earlier ones, as two deliveries that a site installs in turn.

    python3.12 .github/ci/check_component_versions.py [COMMIT ...]

`spt update` refuses a component whose files changed under the same version (VERSION_CONFLICT), so each change needs a
higher version in catalog/file-jobs.json. This reads Git, not the working folder: commit first. Each COMMIT stands for the
place where this branch left it, and origin/main is the default. CI also gives the branch that a pull request goes into.
"""

import json
import re
import subprocess
import sys

CATALOG = "catalog/file-jobs.json"
LOCK = "requirements/py312/core-python.lock"
WHEELS = "requirements/py312-wheels.sha256"
# The six packages in the reporting component, as in scripts/wheel_profile.py.
PACKAGES = {"attrs", "jsonschema", "jsonschema-specifications", "referencing", "rpds-py", "typing-extensions"}


def git(*command, repo="."):
    return subprocess.run(["git", "-C", repo, *command], check=True, capture_output=True, text=True).stdout


def wheels(commit, blobs, repo):
    """What decides the Python packages of the reporting component.

    Its manifest has the checksum of the whole lock, so each line of that counts, also those of other packages. Of the
    checksums, only those of its own packages do. The form of the manifest itself, in scripts/wheel_profile.py, is not compared.
    """
    lines = []
    for line in git("show", f"{commit}:{WHEELS}", repo=repo).splitlines() if WHEELS in blobs else ():
        name = re.split(r"-\d", line.rpartition("/")[2])[0]
        if re.sub(r"[-_.]+", "-", name).lower() in PACKAGES:
            lines.append(line)
    return blobs.get(LOCK), sorted(lines)


def components(commit, repo="."):
    """The version of each component at a commit, and everything that decides its contents."""
    blobs = {}
    for row in git("ls-tree", "-r", "-z", commit, repo=repo).split("\0")[:-1]:
        about, path = row.split("\t", 1)
        blobs[path] = about.split()[2]
    if CATALOG not in blobs:
        return {}
    found = {}
    for name, item in json.loads(git("show", f"{commit}:{CATALOG}", repo=repo))["roles"].items():
        # The same files as copy_role in scripts/file_job_pack.py.
        paths = ["LICENSE", item["guide"], *item["files"], *([item["module"]] if "module" in item else [])]
        parts = {path: blobs.get(path) for path in paths}
        parts |= {f"its {key} in the catalog": item.get(key) for key in ("title", "requires", "guide", "module", "commands")}
        if name == "reporting":
            parts[LOCK], parts["the checksums of its Python packages"] = wheels(commit, blobs, repo)
        found[name] = item["version"], parts
    return found


def conflicts(before, now):
    """The components that a site with `before` could not update to `now`, each with the reason."""
    found = []
    for name in sorted(before.keys() & now.keys()):
        (old, was), (new, has) = before[name], now[name]
        changed = sorted(part for part in was.keys() | has.keys() if was.get(part) != has.get(part))
        if new < old:
            found.append(f"{name} goes back from version {old} to {new}")
        elif changed and new == old:
            found.append(f"{name} is still version {old}, but these changed: {', '.join(changed)}")
    return found


def main(names):
    now, failed = components("HEAD"), False
    if not now:
        print(f"This commit has no {CATALOG}.")
        return 1
    for name in names or ["origin/main"]:
        # A branch that is behind has not lost what it did not get yet, so compare with where the two parted.
        for commit in git("merge-base", "--all", "HEAD", name).split():
            before = components(commit)
            problems = conflicts(before, now)
            failed |= bool(problems)
            print(f"{name}, at {commit[:12]}: {len(before)} components, {len(problems)} that spt update would refuse")
            for problem in problems:
                print(f"  {problem}")
    if failed:
        print(f"Raise the version in {CATALOG}, also in requires of the components that need it. See docs/ci.md.")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
