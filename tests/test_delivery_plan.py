"""Read-only sender decisions, compared with the existing source inventory."""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import delivery_plan as delivery


ROOT = Path(__file__).resolve().parents[1]
IDS = ("verify", "reporting", "saved-jobs", "source-search", "ghidra-reader")


def test_pilot_contract_and_existing_sender_examples():
    assert delivery.pilot_ids() == IDS
    expected = dict(zip(IDS, (8, 2, 5, 5, 15)))
    assert delivery.pilot_versions(verify_version=8, reader_version=15) == expected
    plan = delivery.plan(reversed(IDS), verify_version=8, reader_version=15)
    assert plan["format"] == "spt.delivery-plan/1" and plan["mode"] == "preview"
    assert plan["requested"] == list(IDS)
    assert tuple(plan["checks_to_run"]) == IDS
    components = plan["recipient"]["components"]
    assert {key: row["version"] for key, row in components.items()} == expected
    assert plan["recipient"]["images"] == ["ghidra-reader"]
    assert plan["sender"]["image_recipes"] == ["images/ghidra-mcp/Dockerfile.reader"]
    assert all(row["kind"] == ("image" if key == "ghidra-reader" else "files")
               for key, row in components.items())
    for guide in ("saved-job-components", "source-component"):
        text = (ROOT / f"docs/tasks/{guide}.md").read_text(encoding="utf-8")
        snippet = re.search(r"components\.json.*<<'JSON'\n(.*?)\nJSON", text, re.S)
        for name, example in json.loads(snippet[1]).items():
            assert components[name]["version"] == example["version"]
            assert components[name]["requires"] == example["requires"]
            assert plan["sender"]["inputs"][name][0] == example["guide"]


def test_compare_inventory_with_separate_build_test_and_transfer_roles():
    plan = delivery.plan(["saved-jobs", "source-search"])
    old = plan["comparison"]
    assert len(old["make_images"]) == len(set(old["make_images"])) == 17
    assert set(old["make_images"]) == {p.parent.name for p in ROOT.glob("images/*/Dockerfile")}
    assert old["make_prerequisites"]["symbolic"] == ["python-runtime"]
    assert old["make_prerequisites"]["python-runtime"] == ["tools-base", "python-wheelhouse-image"]
    assert old["alternate_recipes"] == ["images/base/Dockerfile.rocky8",
                                        "images/c-cpp-analysis/Dockerfile.rocky8",
                                        "images/fuzzing/Dockerfile.rocky8",
                                        "images/ghidra-mcp/Dockerfile.reader",
                                        "images/protocol-fuzzing/Dockerfile.rocky8",
                                        "images/python-runtime/Dockerfile.offline"]
    assert re.fullmatch(r"mcr\.microsoft\.com/playwright@sha256:[a-f0-9]{64}", old["external_browser"])
    assert set(old["release_evidence_tools"]) == {"sbom", "image-scanner", "secrets", "osv-scanner"}
    assert "make verify-offline" in old["existing_checks"]
    assert plan["sender"]["image_recipes"] == plan["recipient"]["images"] == []
    assert plan["combined_media"] == {"components": list(IDS), "images": ["ghidra-reader"]}
    assert tuple(plan["recipient"]["components"]) == IDS[:-1]
    assert set(plan["sender"]["inputs"]) == set(IDS[:-1])
    assert not set(old["make_images"]) & plan["recipient"]["components"].keys()
    needs = plan["recipient"]["needs"]
    assert {"Git in /usr/bin or /bin", "venv", "SQLite via Python sqlite3"} <= set(needs)
    assert all("FTS5" not in item for item in needs)


@pytest.mark.parametrize(("task", "included"), [
    ("reporting", ["verify", "reporting"]),
    ("saved-jobs", ["verify", "reporting", "saved-jobs"]),
    ("source-search", ["verify", "source-search"]),
    ("ghidra-reader", ["verify", "ghidra-reader"]),
])
def test_smallest_plans(task, included):
    result = delivery.plan([task, task])
    assert result["requested"] == [task]
    assert list(result["recipient"]["components"]) == included
    assert {"GNU coreutils", "jq"} <= set(result["recipient"]["needs"])
    assert list(result["sender"]["inputs"]) == list(result["checks_to_run"]) == included
    if task == "source-search":
        assert "Git in /usr/bin or /bin" in result["recipient"]["needs"]
        assert "venv" not in result["recipient"]["needs"]
        assert result["recipient"]["images"] == []


def test_source_inputs_cover_the_guide_sender_copy():
    text = (ROOT / "docs/tasks/source-component.md").read_text(encoding="utf-8")
    copied, = re.findall(r'^cp --parents -- ((?:.*\\\n)*.*) "\$task/"$', text, re.M)
    # The plan lists task inputs only. LICENSE is copied but is not one of them.
    files = set(copied.replace("\\\n", " ").split()) - {"LICENSE"}
    assert "commands/source_mcp.py" in files
    assert files <= set(delivery.plan(["source-search"])["sender"]["inputs"]["source-search"])


@pytest.mark.parametrize("revision", [-1, 0, True, 1.5, "1", 2**31])
def test_component_version_bounds(revision):
    with pytest.raises(delivery.PlanError, match="ghidra-reader"):
        delivery.pilot_versions(reader_version=revision)
    with pytest.raises(delivery.PlanError, match="verify"):
        delivery.pilot_versions(verify_version=revision)


def test_wrong_dependency_never_becomes_a_plan(monkeypatch):
    monkeypatch.setitem(delivery.REQUIRES, "saved-jobs", {"reporting": 3})
    with pytest.raises(delivery.PlanError, match="saved-jobs requires reporting revision 3"):
        delivery.plan(["saved-jobs"])


@pytest.fixture
def tree(tmp_path):
    # Copy ordinary files only. No Make executable, image store or prebuilt bundles.
    paths = {"Makefile", "scripts/delivery_plan.py", "scripts/collect-release-evidence.sh",
             ".github/ci/qualify-frontend.sh"}
    paths.update(path.relative_to(ROOT) for path in ROOT.glob("images/*/Dockerfile*"))
    for inputs in delivery.plan(IDS)["sender"]["inputs"].values():
        paths.update(inputs)
    for path in paths:
        (tmp_path / path).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(ROOT / path, tmp_path / path)
    return tmp_path


def cli(root, *args):
    return subprocess.run([sys.executable, "-I", root / "scripts/delivery_plan.py", *args],
                          cwd=root, env={"PATH": ""}, capture_output=True, text=True, timeout=15)


def test_cli_is_offline_read_only_and_deterministic(tree):
    (tree / "Makefile.local").write_text("$(error local files must never be evaluated)\n")

    def snapshot():
        return {p: p.read_bytes() if p.is_file() else None for p in tree.rglob("*")}

    before = snapshot()
    args = ["--select", "saved-jobs", "--select", "source-search"]
    machine = cli(tree, *args, "--json")
    assert machine.returncode == 0 and not machine.stderr
    result = delivery.plan(["source-search", "saved-jobs"])
    assert json.loads(machine.stdout) == {"status": "ok", "result": result, "error": None}
    human = cli(tree, *args)
    assert human.returncode == 0 and not human.stderr
    assert "preview only" in human.stdout
    assert "Selected image roles: 0 | Make inventory: 17" in human.stdout
    assert "Combined media still carries all five components" in human.stdout
    assert "Requires reporting 2" in human.stdout
    assert snapshot() == before


@pytest.mark.parametrize(("args", "code"), [
    ([], "USAGE"),
    (["verify"], "SELECTION"),
    (["frontend-browser", "--select", "saved-jobs"], "UNSUPPORTED"),
    (["source-search", "--reader-version", "1"], "SELECTION"),
    (["ghidra-reader", "--reader-version", "0"], "VERSION"),
    (["ghidra-reader", "--reader-version=1", "--reader-version", "2"], "USAGE"),
])
def test_cli_does_not_fall_back_to_another_selection(args, code):
    proc = cli(ROOT, "--select", *args, "--json")
    assert proc.returncode == 2 and not proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "error" and payload["error"]["code"] == code
    assert payload["error"]["message"] and payload["result"] is None


@pytest.mark.parametrize(("path", "old", "new"), [
    ("Makefile", "base python-wheelhouse-py312", "other python-wheelhouse-py312"),
    ("Makefile", "base python-wheelhouse-py312", "python-wheelhouse-py312 base"),
    ("Makefile", "IMAGES     :=", "IMAGES += foo\nIMAGES     :="),
    ("Makefile", "symbolic: python-runtime", "symbolic: $(PARENT)"),
    ("Makefile", "symbolic: python-runtime", "symbolic: base\nsymbolic: python-runtime"),
    (".github/ci/qualify-frontend.sh", "playwright@sha256:", "playwright:"),
    ("scripts/collect-release-evidence.sh", "/spt-sbom:", "/spt-other:"),
])
def test_drift_requires_review(tree, path, old, new):
    source = tree / path
    text = source.read_text(encoding="utf-8")
    assert old in text
    source.write_text(text.replace(old, new), encoding="utf-8")
    with pytest.raises(delivery.PlanError) as error:
        delivery.plan(["source-search"], root=tree)
    assert error.value.code == "INVENTORY_DRIFT"


def test_missing_selected_input_and_recipe_drift(tree):
    (tree / "commands/saved_jobs.files").unlink()
    assert delivery.plan(["source-search"], root=tree)["recipient"]["images"] == []
    proc = cli(tree, "--select", "saved-jobs", "--json")
    assert proc.returncode == 2 and not proc.stderr
    error = json.loads(proc.stdout)["error"]
    assert error["code"] == "MISSING_INPUT" and "commands/saved_jobs.files" in error["message"]
    (tree / "images/base/Dockerfile.extra").touch()
    with pytest.raises(delivery.PlanError, match="unlisted"):
        delivery.plan(["source-search"], root=tree)
    (tree / "images/ghidra-mcp/Dockerfile.reader").unlink()
    with pytest.raises(delivery.PlanError, match="Dockerfile.reader"):
        delivery.plan(["source-search"], root=tree)
