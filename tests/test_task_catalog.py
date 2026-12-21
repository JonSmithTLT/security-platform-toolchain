"""Check explicit offline task definitions against the source and generated inventory."""

import json
import subprocess
import sys
from pathlib import Path, PurePosixPath

import pytest
from jsonschema import Draft7Validator, ValidationError


ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "catalog" / "capabilities"


def unique_keys(pairs):
    result = dict(pairs)
    assert len(result) == len(pairs), "duplicate JSON field"
    return result


def read(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)


SCHEMA = Draft7Validator(read(ROOT / "schemas/capability.schema.json"))


def check_task(task, name):
    SCHEMA.validate(task)
    assert task["id"] == name
    assert task["guide"] == f"docs/tasks/{name}.md"
    assert (ROOT / "images" / task["runtime"] / "Dockerfile").is_file(), "unknown runtime"
    assert (ROOT / task["guide"]).is_file()
    assert (ROOT / task["test"]).is_file()
    examples = task["examples"]
    assert examples["accept"] != examples["reject"]
    for path in examples.values():
        assert path.startswith(f"examples/{name}/") and (ROOT / path).is_file(), "missing example"

    mounts = {item["path"]: item["mode"] for item in task["mounts"]}
    assert len(mounts) == len(task["mounts"]), "duplicate mount"
    for directory in task["persistent_state"]:
        assert mounts.get(directory) == "rw", "state needs its own writable mount"
    outputs = {item["path"] for item in task["outputs"]}
    assert len(outputs) == len(task["outputs"]), "duplicate output"
    for item in task["outputs"]:
        mount = next((str(p) for p in PurePosixPath(item["path"]).parents if str(p) in mounts), None)
        assert mounts.get(mount) == "rw", "output needs a writable mount"
        if "schema" in item:
            assert (ROOT / item["schema"]).is_file(), "missing output schema"


def test_catalog_includes_only_declared_tasks(tmp_path):
    expected = []
    for path in sorted(CATALOG.glob("*.json")):
        task = read(path)
        check_task(task, path.stem)
        expected.append(task)
    assert expected

    subprocess.run(
        [sys.executable, str(ROOT / "scripts/generate-tool-catalog.py"),
         "--registry", "registry.invalid/example", "--tag", "fixture", "--out-dir", str(tmp_path)],
        cwd=tmp_path, check=True, timeout=10,
    )
    catalog = read(tmp_path / "task-catalog.json")
    inventory = read(tmp_path / "tool-catalog.json")
    summary = (tmp_path / "tool-catalog.md").read_text(encoding="utf-8")
    assert catalog["tasks"] == expected
    images = {p.parent.name for p in (ROOT / "images").glob("*/Dockerfile")}
    assert catalog["images"] == {name: f"registry.invalid/example/spt-{name}:fixture" for name in images}
    assert {item["id"] for item in inventory["tools"]} == {f"spt-{name}" for name in images}
    assert catalog["images_without_tasks"] == sorted(images - {t["runtime"] for t in expected})
    for task in expected:
        assert task["id"] in summary and task["guide"] in summary


def test_job_report_task_matches_the_image():
    task = read(CATALOG / "validate-job-report.json")
    image = ROOT / "images/schema-validator"
    recipe = (image / "Dockerfile").read_text(encoding="utf-8")
    assert task["runtime"] == image.name
    assert f'CMD {json.dumps(task["command"])}' in recipe
    assert task["environment"] == {"VALIDATE_TARGET": "/incoming/job-report.json"}
    assert [(m["path"], m["mode"]) for m in task["mounts"]] == [("/incoming", "ro"), ("/artifacts", "rw")]
    assert task["persistent_state"] == []
    assert {item["path"] for item in task["outputs"]} == {
        "/artifacts/job-report.json",
        "/artifacts/results/schema-validator/tool-result.json",
        "/artifacts/results/schema-validator/raw/validation-summary.json",
    }
    guide = (ROOT / task["guide"]).read_text(encoding="utf-8")
    assert "VALIDATE_TARGET=/incoming/job-report.json" in guide
    assert "spt-schema-validator:" in guide
    assert "--network none" in guide
    for path in task["examples"].values():
        assert path in guide


@pytest.mark.parametrize("change", ["owner", "runtime", "mount", "example", "state"])
def test_broken_task_is_rejected(change):
    task = read(CATALOG / "validate-job-report.json")
    if change == "owner":
        del task["owner_role"]
    elif change == "runtime":
        task["runtime"] = "no-such-image"
    elif change == "mount":
        task["mounts"][1]["mode"] = "ro"
    elif change == "example":
        task["examples"]["reject"] = "examples/validate-job-report/missing.json"
    else:
        task["persistent_state"] = ["/missing"]
    with pytest.raises((ValidationError, AssertionError)):
        check_task(task, "validate-job-report")
