"""Small repository contracts. No image pulls, registry credentials or live services."""

import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from commands.ghidra_reader import build as ghidra_build

SCHEMAS = ROOT / "schemas"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_image_inventory_matches_build_inputs():
    # Read the declaration without executing Makefile targets or local overrides.
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    declarations = re.findall(r"^IMAGES[ \t]*:=[ \t]*(.+)$", makefile, re.MULTILINE)
    assert len(declarations) == 1
    names = declarations[0].split()
    assert names and len(names) == len(set(names))
    images = {p.parent.name for p in (ROOT / "images").glob("*/Dockerfile") if p.is_file()}
    # The reader's build first checks and stages Ghidra: docs/tasks/ghidra-reader.md.
    assert set(names) == images - {"ghidra-reader"}


def test_schemas_are_valid_and_have_distinct_ids():
    schemas = list(SCHEMAS.glob("*.schema.json"))
    assert {"job-report.schema.json", "tool-result.schema.json", "artifact-manifest.schema.json"} <= {
        path.name for path in schemas
    }
    ids = set()
    for path in schemas:
        schema = read_json(path)
        assert schema["$schema"] == "http://json-schema.org/draft-07/schema#", path.name
        Draft7Validator.check_schema(schema)
        assert schema["$id"] and schema["$id"] not in ids, path.name
        ids.add(schema["$id"])


def test_answer_schemas_are_valid_and_named_after_their_form():
    # The answers have the form SPT gives them, spt.NAME/VERSION in spt.NAME.VERSION.json, and no $id.
    answers = SCHEMAS / "answers"
    paths = list(answers.iterdir())
    assert answers / "spt.answer.1.json" in paths
    page = (ROOT / "docs/tasks/answers.md").read_text(encoding="utf-8")
    for path in paths:
        name = re.fullmatch(r"(spt\.[a-z][a-z-]*)\.([1-9][0-9]*)\.json", path.name)
        assert name, path.name
        schema = read_json(path)
        assert schema["$schema"] == "http://json-schema.org/draft-07/schema#", path.name
        Draft7Validator.check_schema(schema)
        # The page lists every form. Those of the Ghidra tools have one row together.
        form = f"{name[1]}/{name[2]}"
        assert f"`{form}`" in page or form.startswith("spt.ghidra-"), f"{form} is not in docs/tasks/answers.md"


# Forms that SPT writes for itself, or into files that have a description of their own. No answer has them.
INTERNAL = {
    "spt.capture-diagnostic/1", "spt.capture-progress/1", "spt.components/1", "spt.file-inventory/1", "spt.fuzz-package/1", "spt.ghidra-reader/1", "spt.grype-db/1",
    "spt.reader-checkpoint/1", "spt.reader-compatibility/1", "spt.search-text/1", "spt.selection/1", "spt.tool-result/2", "spt.version-holds/1", "spt.version-pins/1", "spt.wheel-profile/1",
    "spt.server-health/1"}   # of SPT 1, which status.py still recognizes


def test_every_form_that_the_code_writes_is_published():
    """Or a program could not know what an answer holds. The page and the file go together, as the test above says."""
    written = set()
    for path in subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], check=True, capture_output=True, text=True).stdout.split("\0"):
        if path and not path.startswith(("docs/", "schemas/", "tests/", ".github/ci/test_")) and (ROOT / path).is_file():
            written |= set(re.findall(r"""["'](spt\.[a-z][a-z-]*/[1-9][0-9]*)["']""", (ROOT / path).read_text(encoding="utf-8", errors="ignore")))
    published = {re.sub(r"\.([1-9][0-9]*)\.json$", r"/\1", path.name) for path in (SCHEMAS / "answers").iterdir()}
    assert written - published - INTERNAL == set() and INTERNAL <= written and not INTERNAL & published


@pytest.mark.parametrize("status", ["success", "failure", "error"])
def test_report_preserves_job_and_status(tmp_path, status):
    output = tmp_path / "report.json"
    schema = SCHEMAS / "job-report.schema.json"
    subprocess.run(
        [sys.executable, str(ROOT / "common/emit-job-report.py"),
         "--schema", str(schema), "--output", str(output), "--job-id", "ci-report",
         "--tool", "fixture", "--status", status],
        check=True, capture_output=True, timeout=20,
    )
    report = read_json(output)
    Draft7Validator(read_json(SCHEMAS / "answers/spt.answer.1.json")).validate(report)
    job = report["data"]["job"]
    assert (job["id"], job["tool"], job["exit_code"]) == ("ci-report", "fixture", int(status != "success"))
    assert job["seconds"] is None  # nobody said it
    assert report["status"] == ("error" if status == "error" else "ok")


def test_rejects_empty_job_id(tmp_path):
    output = tmp_path / "invalid.json"
    result = subprocess.run(
        [sys.executable, str(ROOT / "common/emit-job-report.py"),
         "--schema", str(SCHEMAS / "job-report.schema.json"), "--output", str(output),
         "--job-id", "", "--tool", "fixture", "--status", "success"],
        check=False, capture_output=True, timeout=20,
    )
    assert result.returncode != 0 and not output.exists()


def test_normalizer_fixtures_and_sarif():
    fixtures = ROOT / "tests/fixtures/normalizers"
    expected = {p.name for p in fixtures.iterdir() if p.is_dir()}
    assert {"gitleaks", "osv", "semgrep", "trufflehog"} <= expected
    result = subprocess.run(
        [sys.executable, str(ROOT / "tests/normalizer_fixtures.py")],
        cwd=ROOT, check=True, capture_output=True, text=True, timeout=30,
    )
    passed = [line.removeprefix("PASS ") for line in result.stdout.splitlines()
              if line.startswith("PASS ")]
    assert sorted(passed) == sorted(expected)


def test_frontend_lock_matches_manifest():
    root = ROOT / "requirements/frontend"
    for version in ("", "-1.0"):
        package = read_json(root / f"package{version}.json")
        assert package["dependencies"]
        name = f"package-lock{version}.json"
        lock = read_json(root / name)["packages"][""]
        for key in ("name", "version", "dependencies", "devDependencies",
                    "peerDependencies", "optionalDependencies"):
            assert package.get(key) == lock.get(key), (name, key)


def recipe_files(recipe, tracked):
    """The tracked files that a Dockerfile takes from the repository, and the Dockerfile itself."""
    found = {recipe}
    text = (ROOT / recipe).read_text(encoding="utf-8").replace("\\\n", " ")
    for line in re.findall(r"^COPY\s+(.+)$", text, re.MULTILINE):
        words = line.split()
        if any(word.startswith("--from=") for word in words):
            continue
        for source in [word.rstrip("/") for word in words if not word.startswith("--")][:-1]:
            found |= {name for name in tracked if name == source or name.startswith(source + "/")
                      or fnmatch.fnmatchcase(name, source) and name.count("/") == source.count("/")}
    return found


COMPILERS = ["tools-base/Dockerfile", "tools-base/Dockerfile.compilers"]
# What each qualification builds from the repository. Its scripts name the other files.
BUILDS = {
    "chain": [*COMPILERS, "native-rocky8/Dockerfile", "qa-native/Dockerfile", "qa-protocol/Dockerfile"],
    "image": ["tools-base/Dockerfile", "search/Dockerfile"],
    "mcp-server": ["tools-base/Dockerfile", "search/Dockerfile"],
    "native": [*COMPILERS, "native-rocky8/Dockerfile"],
    "qa": [*COMPILERS, "qa-native/Dockerfile", "qa-protocol/Dockerfile"],
    "reader": ["tools-base/Dockerfile", "ghidra-reader/Dockerfile"],
    "research-chain": [*COMPILERS, "ghidra-reader/Dockerfile", "native-rocky8/Dockerfile", "qa-native/Dockerfile",
                       "search/Dockerfile"],
    "results-site": [*COMPILERS, "tools-base/Dockerfile.node", "ghidra-reader/Dockerfile", "native-rocky8/Dockerfile",
                     "qa-native/Dockerfile", "search/Dockerfile", "frontend-node-toolchain/Dockerfile",
                     "frontend-browser/Dockerfile"],
    "scanners": ["tools-base/Dockerfile", "scanners/Dockerfile"],
    "frontend": ["tools-base/Dockerfile", "tools-base/Dockerfile.node", "frontend-node-toolchain/Dockerfile", "frontend-browser/Dockerfile"],
}
SCRIPT = re.compile(r"(?:\.github/ci|scripts|tests/containers|mcp-servers)/[\w.-]+\.(?:sh|py)")


def named_files(text, folder, tracked):
    """The tracked files that a workflow or a script names: by path, by a folder they are in, or by an import."""
    found = set()
    text = re.sub(r"^\s*#.*$", "", text, flags=re.MULTILINE)
    for name in re.findall(r"[\w.-]+(?:/[\w.-]+)+", text):
        # A path can follow a variable, such as $root/scripts/check.py.
        for start in (name.rstrip("./"), name.rstrip("./").partition("/")[2]):
            if "/" in start:
                # A script names a guide in its messages.
                found |= {one for one in tracked if not one.endswith(".md") and (one == start or one.startswith(start + "/"))}
    for package, names in re.findall(r"^\s*from ([\w.]+) import ([\w, ]+)", text, re.MULTILINE):
        path = package.replace(".", "/")
        # The checks in the real images import each other as a package below tests/.
        for start in ("", f"{folder}/", "tests/"):
            found |= {f"{start}{path}.py", f"{start}{path}/__init__.py", f"{start}{path.rpartition('/')[0]}/__init__.py",
                      *(f"{start}{path}/{name.strip()}.py" for name in names.split(","))} & tracked
    return found | {f"{folder}/{name}.py" for name in re.findall(r"^\s*import (\w+)", text, re.MULTILINE)} & tracked


@pytest.mark.parametrize("path", sorted((ROOT / ".github/workflows").glob("*-qualification.yml")), ids=lambda path: path.stem)
def test_a_change_to_a_file_of_an_image_or_its_check_starts_its_qualification(path):
    """A file that the paths leave out can break the image or the check unseen until the night.

    This finds what the recipes copy, what the reader's build stages, and what the scripts of the job name, also through
    one other script. A path that a script puts together from parts is not found.
    """
    tracked = set(subprocess.run(["git", "ls-files"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.splitlines())
    text = path.read_text(encoding="utf-8")
    block = re.search(r"^    paths:\n((?:      - .+\n)+)", text, re.MULTILINE)
    assert block, path.name
    names = [name.strip("'\"") for name in re.findall(r"^      - (.+)$", block[1], re.MULTILINE)]
    assert not [name for name in names if name.startswith("!")], "an exclusion can hide a file from this test"
    patterns = [re.compile(re.escape(name).replace(r"\*\*/", "(?:.*/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*")) for name in names]
    job = text[block.end():]
    needed, waiting, seen = {path.relative_to(ROOT).as_posix()}, [(job, "", 0)], set()
    for recipe in BUILDS[path.stem.removesuffix("-qualification")]:
        needed |= recipe_files(f"images/{recipe}", tracked)
    while waiting:
        words, folder, depth = waiting.pop(0)
        found = named_files(words, folder, tracked)
        if re.search(r"docker build [^\n]* \.(?=\s|$)", words.replace("\\\n", " ")):
            needed.add(".dockerignore")
        needed |= found
        for name in sorted(found - seen):
            seen.add(name)
            if depth < 2 and SCRIPT.fullmatch(name):
                waiting.append(((ROOT / name).read_text(encoding="utf-8"), name.rpartition("/")[0], depth + 1))
    if ghidra_build.RECIPE in needed:
        needed |= {*ghidra_build.SOURCES, ghidra_build.RECIPE, "catalog/versions/ghidra-reader.json"}
        needed |= {name for name in tracked if name.startswith("requirements/ghidra/cp312/")}
    if re.search(r"^\s*(?:run: )?make ", job, re.MULTILINE):
        needed |= {"Makefile", ".dockerignore"}
        if re.search(r"^\s*(?:run: )?make .*\bsearch\b", job, re.MULTILINE):
            needed.add("scripts/fetch_wheelhouse.py")
    missing = sorted(name for name in needed if not any(pattern.fullmatch(name) for pattern in patterns))
    assert not missing, f"{path.name} does not start when these change"


def test_nightly_qualification_schedules_match_docs():
    # Read the triggers as text: the CI requirements have no YAML parser.
    workflows = sorted((ROOT / ".github/workflows").glob("*-qualification.yml"))
    assert workflows
    starts = {}
    for path in workflows:
        text = path.read_text(encoding="utf-8")
        # The cron line must sit directly under on.schedule, and be the only one in the file.
        block = re.search(r"^on:\n(?:(?:[ \t].*)?\n)*?  schedule:\n((?:    - cron: .*\n)+)",
                          text, re.MULTILINE)
        assert block, path.name
        crons = re.findall(r"^    - cron: '([^']*)'[ \t]*(?:#[ \t]*(\S+))?$",
                           block.group(1), re.MULTILINE)
        assert len(crons) == 1, path.name
        assert len(re.findall(r"^[ \t]*-?[ \t]*cron:", text, re.MULTILINE)) == 1, path.name
        cron, comment = crons[0]
        match = re.fullmatch(r"([0-9]{1,2}) ([0-9]{1,2}) \* \* \*", cron)
        assert match, path.name
        minute, hour = (int(part) for part in match.groups())
        # Minute 0 is GitHub's busiest time for scheduled runs.
        assert 0 < minute < 60 and hour < 24, path.name
        start = f"{hour:02}:{minute:02}"
        assert comment in ("", start), path.name
        starts[path.name] = (hour * 60 + minute, start)
    # At least 10 minutes apart, across midnight too, so the nightly runs do not start together.
    times = sorted(time for time, _ in starts.values())
    gaps = [b - a for a, b in zip(times, times[1:] + [times[0] + 24 * 60])]
    assert min(gaps) >= 10, "qualification crons start too close together"
    docs = (ROOT / "docs/ci.md").read_text(encoding="utf-8")
    section = re.search(r"^## Nightly qualification\n(.*?)^## ", docs, re.MULTILINE | re.DOTALL)
    assert section
    rows = re.findall(r"^\| \[[^]]+\]\(\.\./\.github/workflows/([^)]+)\) \| ([0-9]{2}:[0-9]{2}) \|$",
                      section.group(1), re.MULTILINE)
    assert len(rows) == len(dict(rows))
    assert dict(rows) == {name: start for name, (_, start) in starts.items()}


def test_version_currency_workflow_writes_only_the_issue():
    # Read as text: the CI requirements have no YAML parser.
    text = (ROOT / ".github/workflows/version-currency.yml").read_text(encoding="utf-8")
    assert re.findall(r"^permissions:.*$", text, re.MULTILINE) == ["permissions: {}"]
    # Every permission in the file: the report job reads, and only the issue job writes.
    assert re.findall(r"^[ \t]+([a-z-]+):[ \t]*(read|write)\b", text, re.MULTILINE) == [
        ("contents", "read"), ("issues", "write")]
    _, _, body = text.partition("\njobs:\n")
    assert body and "\njobs:\n" not in body
    jobs = dict(re.findall(r"^  ([a-z-]+):\n((?:(?:    .*)?\n)*)", body, re.MULTILINE))
    assert set(jobs) == {"report", "issue"}
    issue = jobs["issue"]
    assert re.findall(r"^    if:.*$", issue, re.MULTILINE) == [
        "    if: github.event_name == 'schedule' && github.ref == 'refs/heads/main'"]
    assert re.search(r"^    permissions:\n      issues: write\b.*\n    [a-z]", issue, re.MULTILINE)
    assert "uses:" not in issue
    assert re.search(r"^    permissions:\n      contents: read\n    [a-z]", jobs["report"], re.MULTILINE)


def test_no_workflow_step_gets_the_text_of_a_pull_request_or_commit():
    # Actions prints the variables and the script of a step. The log keeps a text that was replaced later.
    # A command that fetches such a text and prints it is not found here.
    whole = r"github|github\.event|github\.event\.(?:pull_request|head_commit|commits|merge_group)"
    said = re.compile(rf"\bgithub\.event\b[\w.*\[\]]*\.(?:title|body|message)\b|\btoJSON\(\s*(?:{whole})\s*\)|\bgithub\.event\.commits\b", re.IGNORECASE)

    def spoken(text):
        """Expressions that give the text, written as Actions reads them: x['y'] is x.y."""
        for expression in re.findall(r"\$\{\{(.*?)\}\}", re.sub(r"\{\d+\}", "", text), re.DOTALL):
            if said.search(re.sub(r"\[\s*'(\w+)'\s*\]", r".\1", expression)):
                yield " ".join(expression.split())

    for bad in ("${{ github.event.pull_request.body }}", "${{ toJSON(github.event) }}", "${{ toJSON(github['event']) }}",
                "${{ format('{0} {1}', github.event.number, github.event.pull_request.title) }}", "${{ github['event']['pull_request']['title'] }}",
                "${{ github.event.head_commit.message }}", "${{ format('{0}',\n  github.event.issue.body) }}",
                "${{ join(github.event.commits.*.message) }}"):
        assert list(spoken(bad)), bad
    for good in ("${{ steps.notes.outputs.title }}", "${{ github.event.pull_request.number }}", "${{ toJSON(github.event.pull_request.number) }}"):
        assert not list(spoken(good)), good
    files = [*(ROOT / ".github/workflows").glob("*.y*ml"), *(ROOT / ".github/actions").rglob("action.y*ml")]
    assert files
    assert [(path.name, found) for path in files for found in spoken(path.read_text(encoding="utf-8"))] == []


def test_dependabot_ignores_only_the_planned_platform_moves():
    text = (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    ignored = {}
    for block in re.split(r"^  - ", text, flags=re.MULTILINE)[1:]:
        ecosystem = re.match(r"package-ecosystem: (\S+)\n", block)
        folders = re.findall(r"^    directory: (\S+)$", block, re.MULTILINE)
        for listed in re.findall(r"^    directories:\n((?:      - .*\n)+)", block, re.MULTILINE):
            folders += re.findall(r"^      - (\S+)$", listed, re.MULTILINE)
        assert ecosystem and folders, block
        rules = re.search(r"^    ignore:\n((?:      .*\n)+)", block, re.MULTILINE)
        if rules:
            entries = re.findall(r"^      - dependency-name: (\S+)\n        versions: (\[.*\])$",
                                 rules.group(1), re.MULTILINE)
            assert len(entries) == rules.group(1).count("dependency-name"), block
            for folder in folders:
                ignored[(ecosystem.group(1), folder)] = {name: json.loads(versions) for name, versions in entries}
        else:
            assert "ignore:" not in block, block
    # Every image whose recipe starts from Rocky's own image, so that a new one cannot be forgotten.
    rocky = {"/" + path.parent.relative_to(ROOT).as_posix() for path in (ROOT / "images").glob("*/Dockerfile*")
             if "docker.io/library/rockylinux:" in path.read_text(encoding="utf-8")}
    assert ignored == {("docker", folder): {"library/rockylinux": [">= 9"]} for folder in rocky}
