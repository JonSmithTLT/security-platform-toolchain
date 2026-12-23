"""Check explicit offline task definitions against the source and generated inventory."""

import json
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

import pytest
from jsonschema import Draft7Validator, ValidationError


ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "catalog" / "capabilities"
GENERATOR = ROOT / "scripts/generate-tool-catalog.py"
# A complete definition for the checks below. No image has a defined task now.
SAMPLE = ROOT / "tests/fixtures/task-definition.json"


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


def generate(script, out):
    return subprocess.run(
        [sys.executable, script, "--registry", "registry.invalid/example", "--tag", "fixture", "--out-dir", out],
        cwd=out.parent, timeout=10, capture_output=True, text=True,
    )


def test_catalog_includes_only_declared_tasks(tmp_path):
    expected = []
    for path in sorted(CATALOG.glob("*.json")):
        task = read(path)
        check_task(task, path.stem)
        expected.append(task)

    out = tmp_path / "out"
    proc = generate(GENERATOR, out)
    assert proc.returncode == 0, proc.stderr
    catalog = read(out / "task-catalog.json")
    inventory = read(out / "tool-catalog.json")
    summary = (out / "tool-catalog.md").read_text(encoding="utf-8")
    assert catalog["tasks"] == expected
    images = {p.parent.name for p in (ROOT / "images").glob("*/Dockerfile")}
    assert catalog["images"] == {name: f"registry.invalid/example/spt-{name}:fixture" for name in images}
    assert {item["id"] for item in inventory["tools"]} == {f"spt-{name}" for name in images}
    assert catalog["images_without_tasks"] == sorted(images - {t["runtime"] for t in expected})
    for task in expected:
        assert task["id"] in summary and task["guide"] in summary


def test_generator_lists_a_defined_task_and_rejects_an_unknown_runtime(tmp_path):
    task = read(SAMPLE)
    check_task(task, "validate-job-report")
    script = tmp_path / "scripts/generate-tool-catalog.py"
    definition = tmp_path / "catalog/capabilities/validate-job-report.json"
    for name in ("python-runtime", "other"):
        (tmp_path / "images" / name).mkdir(parents=True)
        (tmp_path / "images" / name / "Dockerfile").touch()
    for path in (script, definition):
        path.parent.mkdir(parents=True)
    shutil.copyfile(GENERATOR, script)
    shutil.copyfile(SAMPLE, definition)
    proc = generate(script, tmp_path / "out")
    assert proc.returncode == 0, proc.stderr
    catalog = read(tmp_path / "out/task-catalog.json")
    assert catalog["tasks"] == [task] and catalog["images_without_tasks"] == ["other"]
    summary = (tmp_path / "out/tool-catalog.md").read_text(encoding="utf-8")
    assert task["id"] in summary and task["guide"] in summary
    definition.write_text(json.dumps({**task, "runtime": "no-such-image"}), encoding="utf-8")
    proc = generate(script, tmp_path / "bad")
    assert proc.returncode and "Check task ID and runtime" in proc.stderr


@pytest.mark.parametrize("change", ["owner", "runtime", "mount", "example", "state"])
def test_broken_task_is_rejected(change):
    task = read(SAMPLE)
    if change == "owner":
        del task["owner_role"]
    elif change == "runtime":
        task["runtime"] = "no-such-image"
    elif change == "mount":
        task["mounts"][2]["mode"] = "ro"
    elif change == "example":
        task["examples"]["reject"] = "examples/validate-job-report/missing.json"
    else:
        task["persistent_state"] = ["/missing"]
    with pytest.raises((ValidationError, AssertionError)):
        check_task(task, "validate-job-report")
