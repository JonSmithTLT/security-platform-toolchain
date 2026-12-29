"""Run the sbom wrapper with a stand-in Syft."""

import json
import os
import shutil
import sys

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("jq"), reason="runs the wrapper with Linux bash and jq")

# syft TARGET --output FORMAT=FILE [--output syft-json=FILE]
FAKE_SYFT = r"""#!/bin/sh
echo "fake syft: $*"
[ -z "${FAKE_STOP:-}" ] || kill -TERM "$PPID"
[ "$FAKE_LIST" = none ] || printf '%s' "$FAKE_LIST" > "${3#*=}"
[ "$4" != --output ] || printf '%s' "${FAKE_DETAILS:-{\}}" > "${5#*=}"
[ -z "${FAKE_LOG:-}" ] || echo "$FAKE_LOG"
exit "${FAKE_RC:-0}"
"""
LIST = json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "zlib"}, {"name": "xz"}]})


@pytest.fixture
def sbom(tmp_path, installed):
    fake = tmp_path / "fake-bin"
    fake.mkdir()
    (fake / "syft").write_text(FAKE_SYFT, encoding="utf-8")
    (fake / "syft").chmod(0o755)
    out = tmp_path / "out"

    def run(**settings):
        path = os.pathsep.join((str(fake), str(tmp_path / "runtime"), os.environ["PATH"]))
        target = tmp_path / "target"
        target.mkdir(exist_ok=True)
        (target / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
        proc = installed("run-sbom", out, "sbom-test", check=False,
                         **{"PATH": path, "TARGET_REPO": str(target), "FAKE_LIST": LIST, **settings})
        read = [json.loads((out / name).read_text(encoding="utf-8"))
                for name in ("job-report.json", "results/sbom/tool-result.json")]
        return proc, *read

    run.out = out
    return run


def test_a_written_list_is_counted_and_copied(sbom):
    proc, job, result = sbom()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert (job["tool"], job["status"], job["exit_code"], job["component_count"]) == ("sbom", "success", 0, 2)
    assert "reason" not in job and result["target"].endswith("/target") and result["findings"] == []
    for name in ("sbom/sbom.cyclonedx.json", "results/sbom/raw/sbom.cyclonedx.json"):
        assert (sbom.out / name).read_text(encoding="utf-8") == LIST


def test_other_formats_have_no_count(sbom):
    proc, job, _ = sbom(SBOM_FORMAT="syft-table", FAKE_LIST="NAME VERSION TYPE")
    assert proc.returncode == 0 and job["status"] == "success" and "component_count" not in job
    assert (sbom.out / "sbom/sbom.syft-table").is_file()


@pytest.mark.parametrize("settings, reason", [
    ({"FAKE_RC": "1"}, "syft failed with exit code 1"),
    ({"FAKE_LIST": "none"}, "syft wrote no list"),
    ({"FAKE_LIST": ""}, "syft wrote no list"),
    ({"FAKE_LIST": "not json"}, "unreadable list"),
    ({"FAKE_LIST": " \n"}, "unreadable list"),
])
def test_a_missing_list_is_an_error(sbom, settings, reason):
    # An earlier list in the same folder must not stand in for this one.
    assert sbom()[0].returncode == 0
    assert sbom(SBOM_FORMAT="spdx-json")[0].returncode == 0
    assert [path.name for path in sbom.out.glob("sbom/*")] == ["sbom.spdx.json"]
    proc, job, result = sbom(**settings)
    assert proc.returncode == 20
    assert job["status"] == "error" and job["exit_code"] == 20 and reason in job["reason"]
    assert result["status"] == "error" and result["reason"] == job["reason"]
    assert "component_count" not in job
    assert not list(sbom.out.glob("sbom/*")) and not list(sbom.out.glob("results/sbom/raw/*"))


def test_a_link_to_a_folder_is_read(sbom, tmp_path):
    (tmp_path / "current").symlink_to("target")
    for prefix in ("", "dir:"):
        assert sbom(TARGET_REPO=f"{prefix}{tmp_path / 'current'}")[0].returncode == 0


def test_a_stopped_run_is_an_error(sbom):
    proc, job, _ = sbom(FAKE_STOP="1")
    assert proc.returncode == 20 and "was stopped" in job["reason"]
    assert not list(sbom.out.glob("sbom/*"))


def test_an_empty_folder_is_an_error(sbom, tmp_path):
    (tmp_path / "empty").mkdir()
    proc, job, _ = sbom(TARGET_REPO=str(tmp_path / "empty"))
    assert proc.returncode == 20 and "target folder is empty" in job["reason"]


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="needs paths the test user cannot read")
@pytest.mark.parametrize("kind", ["file", "folder", "target", "everything"])
def test_an_unreadable_path_is_an_error(sbom, tmp_path, kind):
    target = tmp_path / "private"
    (target / "sub").mkdir(parents=True)
    (target / "sub/package.json").write_text("{}", encoding="utf-8")
    path = {"file": target / "sub/package.json", "folder": target / "sub", "target": target}.get(kind, target / "sub")
    if kind != "everything":
        (target / "readable.txt").write_text("x", encoding="utf-8")
    path.chmod(0)
    try:
        proc, job, _ = sbom(TARGET_REPO=f"dir:{target}")
    finally:
        path.chmod(0o700)
    if kind == "target":
        assert proc.returncode == 20 and "not readable" in job["reason"]
        assert not list(sbom.out.glob("sbom/*"))
    elif kind == "everything":
        assert proc.returncode == 20 and "can be read" in job["reason"]
    else:
        assert proc.returncode == 30 and job["status"] == "failure" and job["component_count"] == 2
        assert [(gap["code"], gap["at"]) for gap in job["gaps"]] == [("NOT_READABLE", [str(path.relative_to(target))])]
        assert list(sbom.out.glob("sbom/*"))


def test_what_syft_did_not_understand_is_named(sbom, tmp_path):
    details = {"files": [
        {"location": {"path": "/app/bad.jar"}, "unknowns": ["java-archive-cataloger: unable to read files from java archive: zip: not a valid zip file"]},
        # Syft notes these for files that are no package.
        {"location": {"path": "/prog"}, "unknowns": ["file-executable-cataloger: unable to determine executable kind", "no package identified in executable file"]},
        {"location": {"path": "/big.zip"}, "unknowns": ["archive not cataloged"]},
        {"location": {"path": "/fine"}}]}
    log = f'[0000]  WARN unable to access path="{tmp_path}/target/private": open {tmp_path}/target/private: permission denied'
    proc, job, _ = sbom(FAKE_DETAILS=json.dumps(details), FAKE_LOG=log)
    assert proc.returncode == 30, proc.stderr
    assert [(gap["code"], gap["count"], gap["at"]) for gap in job["gaps"]] == [
        ("NOT_READABLE", 1, ["private"]), ("PACKAGES_NOT_READ", 1, ["app/bad.jar"])]
    assert job["reason"].startswith("not everything was scanned: ")
    assert sorted(path.name for path in (sbom.out / "results/sbom").iterdir()) == ["not-scanned.jsonl", "raw", "tool-result.json"]
    # A list for which that is not known is not a whole one.
    proc, job, _ = sbom(FAKE_DETAILS="cut")
    assert proc.returncode == 20 and "cannot tell what syft did not read" in job["reason"]
