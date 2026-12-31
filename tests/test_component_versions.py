"""The check that a changed file job component gets a new version, on a small repository with known deliveries."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

CHECK = Path(__file__).resolve().parents[1] / ".github/ci/check_component_versions.py"


class Repository:
    def __init__(self, folder):
        self.folder = folder
        folder.mkdir()
        self.git("init", "-q", "-b", "main")
        self.roles = {
            "reporting": {"version": 1, "title": "Reports", "requires": {}, "guide": "guide.md", "files": ["schema.json"]},
            "convert": {"version": 1, "title": "Convert", "requires": {"reporting": 1}, "guide": "guide.md", "module": "convert.py",
                        "commands": {"convert": "tool"}, "files": ["parser.py"]},
        }
        wheel = "0" * 64 + "  core-python/{}-1.0-py3-none-any.whl\n"
        self.write({"LICENSE": "MIT\n", "guide.md": "Guide\n", "schema.json": "{}\n", "convert.py": "1\n", "parser.py": "1\n",
                    "requirements/py312/core-python.lock": "attrs==1.0\nrpds-py==1.0\nuvicorn==1.0\n",
                    "requirements/py312-wheels.sha256": wheel.format("attrs") + wheel.format("rpds_py") + wheel.format("uvicorn")})
        self.commit()

    def git(self, *command):
        who = {f"GIT_{role}_{what}": "nobody@localhost" for role in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")}
        return subprocess.run(["git", "-c", "commit.gpgsign=false", *command], cwd=self.folder, check=True, capture_output=True, text=True,
                              env={**os.environ, **who, "GIT_CONFIG_GLOBAL": os.devnull}).stdout.strip()

    def write(self, files):
        for name, text in files.items():
            path = self.folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    def commit(self, files=(), **versions):
        for name, version in versions.items():
            self.roles[name]["version"] = version
        self.write({**dict(files), "catalog/file-jobs.json": json.dumps({"format": "spt.file-jobs/1", "roles": self.roles})})
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "Change")

    def check(self, *names):
        done = subprocess.run([sys.executable, CHECK, *names], cwd=self.folder, capture_output=True, text=True, timeout=30)
        assert not done.stderr, done
        return done.returncode, [line.strip() for line in done.stdout.splitlines() if line.startswith("  ")]


@pytest.fixture
def repo(tmp_path):
    repo = Repository(tmp_path / "project")
    repo.git("checkout", "-q", "-b", "work")
    return repo


def test_a_changed_file_needs_a_new_version(repo):
    repo.commit({"parser.py": "2\n"})
    assert repo.check("main") == (1, ["convert is still version 1, but these changed: parser.py"])
    repo.commit(convert=2)
    assert repo.check("main") == (0, [])
    repo.commit(convert=1)
    repo.git("checkout", "-q", "-b", "later")
    repo.commit(convert=3)
    repo.git("branch", "-f", "main")
    repo.commit(convert=2)
    assert repo.check("main") == (1, ["convert goes back from version 3 to 2"])


@pytest.mark.parametrize("path, components", [("LICENSE", ["convert", "reporting"]), ("guide.md", ["convert", "reporting"]),
                                              ("schema.json", ["reporting"]), ("convert.py", ["convert"]), ("README.md", [])])
def test_each_file_belongs_to_its_components(repo, path, components):
    repo.commit({path: "Changed\n"})
    code, rows = repo.check("main")
    assert code == bool(components) and [row.split()[0] for row in rows] == components


def test_a_change_of_the_catalog_alone_counts(repo):
    repo.roles["convert"]["title"] = "Convert reports"
    repo.roles["convert"]["commands"] = {"convert": "tool", "again": "tool"}
    repo.commit()
    assert repo.check("main") == (1, ["convert is still version 1, but these changed: its commands in the catalog, its title in the catalog"])


def test_each_line_of_the_lock_counts(repo):
    """The component has the checksum of the whole lock, so a package that it does not use changes it too."""
    lock = "requirements/py312/core-python.lock"
    repo.commit({lock: (repo.folder / lock).read_text().replace("uvicorn==1.0", "uvicorn==1.1")})
    assert repo.check("main") == (1, [f"reporting is still version 1, but these changed: {lock}"])


@pytest.mark.parametrize("package, code", [("rpds_py", 1), ("uvicorn", 0)])
def test_only_the_checksums_of_its_own_packages_count(repo, package, code):
    sums = "requirements/py312-wheels.sha256"
    row = "0" * 64 + f"  core-python/{package}-"
    repo.commit({sums: (repo.folder / sums).read_text().replace(row, row.replace("0" * 64, "1" * 64))})
    assert repo.check("main") == (code, ["reporting is still version 1, but these changed: the checksums of its Python packages"] * code)


def test_two_branches_that_took_the_same_number(repo):
    """Both raised the version for a change of their own. The merge has files that neither delivery had."""
    repo.commit({"parser.py": "2\n"}, convert=2)
    repo.git("checkout", "-q", "main")
    repo.commit({"convert.py": "2\n"}, convert=2)
    repo.git("checkout", "-q", "work")
    assert repo.check("main") == (0, [])  # A branch that is only behind is no conflict yet.
    repo.git("merge", "-q", "--no-ff", "-m", "Merge", "main")
    # In CI, the first parent of the merge is the branch before it.
    assert repo.check("HEAD^1", "main") == (1, ["convert is still version 2, but these changed: convert.py",
                                                "convert is still version 2, but these changed: parser.py"])
    repo.commit(convert=3)
    assert repo.check("HEAD^1^1", "main") == (0, [])


def test_new_and_removed_components_need_nothing(repo):
    repo.roles["diff"] = {**repo.roles["convert"], "commands": {"diff": "tool"}}
    del repo.roles["convert"]
    repo.commit()
    assert repo.check("main") == (0, [])


def test_a_commit_without_a_catalog_is_no_pass(repo):
    repo.git("rm", "-q", "catalog/file-jobs.json")
    repo.git("commit", "-q", "-m", "Remove")
    assert repo.check("main")[0] == 1


def test_each_component_of_spt_needs_the_versions_that_are_there():
    """`requires` names exact versions. A delivery with another number is refused, and the pack stops."""
    roles = json.loads((CHECK.parents[2] / "catalog/file-jobs.json").read_text(encoding="utf-8"))["roles"]
    needs = {(name, other): version for name, item in roles.items() for other, version in item["requires"].items()}
    assert needs and needs == {(name, other): roles[other]["version"] for name, other in needs}
