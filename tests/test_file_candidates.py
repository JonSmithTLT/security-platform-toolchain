"""Exercise the offline name lookup with synthetic records and no external data."""

import hashlib
import json
import os
import re
import runpy
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from commands.file_jobs import candidates
from scripts import candidate_data
from scripts.check_smoke_job import check_manifest


ROOT = Path(__file__).resolve().parents[1]
RESULTS = Path("results/dependency-review")
RAW = RESULTS / "raw/enrichment-candidates.json"
RANGES = [{"type": "ECOSYSTEM", "events": [{"introduced": "99"}]}]


def read(path):
    return json.loads(path.read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(folder, *, age=0):
    index = folder / "fixture.sqlite"
    data = folder / "local pack"
    with closing(sqlite3.connect(index)) as conn:
        runpy.run_path(str(ROOT / "scripts/build-cve-index.py"))["init_db"](conn)
        conn.execute("INSERT INTO vulnerabilities(cve, summary, cvss_score, source_osv) "
                     "VALUES ('demo-1', 'Synthetic row', 7.5, 1), ('demo-2', 'No score', NULL, 0)")
        conn.execute("INSERT INTO aliases VALUES ('sample-alias', 'demo-1', 'fixture')")
        conn.executemany("INSERT INTO packages VALUES (?, 'spt-sample', ?, 'fixture', ?)", [
            ("npm", "demo-2", "[]"), ("PyPI", "demo-1", json.dumps(RANGES)),
        ])
        conn.commit()
    date = datetime.now(timezone.utc).date() - timedelta(days=age)
    digest = candidate_data.prepare(index, data, date.isoformat(), "fixture")
    return index, data, digest


def run(source, out, data, digest, *, days=7, error=None):
    proc = subprocess.run(
        [sys.executable, "-I", "-B", ROOT / "scripts/file_jobs.py", "candidates", "--input", source,
         "--artifacts", out, "--data", data, "--data-sha256", digest, "--max-age-days", str(days)],
        cwd=out.parent, env={**os.environ, "JOB_ID": "example"}, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=20,
    )
    assert proc.returncode == (1 if error else 0), (proc.stdout, proc.stderr)
    reply = json.loads(proc.stdout)
    assert reply["status"] == ("error" if error else "ok")
    info = reply["error" if error else "result"]
    assert info["report"] == str(out / "job-report.json")
    assert info["manifest_sha256"] == sha(out / "manifest.json")
    check_manifest(out, "example")
    report = read(out / "job-report.json")
    assert report["tool"] == "dependency-review" and report["exit_code"] == proc.returncode
    assert report["results"] == read(out / RESULTS / "tool-result.json")
    assert report["version_evaluated"] is False
    if error:
        assert info["code"] == "JOB_FAILED" and info["detail_code"] == report["error_code"] == error
        assert report["lookup_status"] == "failed" and report["status"] == "failure"
        assert "candidate_count" not in report and not (out / RAW).exists()
    else:
        raw = read(out / RAW)
        assert reply["error"] is None and report["status"] == "success"
        assert report["input_sha256"] == sha(source)
        assert report["snapshot"]["data_sha256"] == digest
        assert report["snapshot"]["max_age_days"] == days
        assert report["snapshot"]["source"] == "fixture"
        for key in ("input_sha256", "snapshot", "lookup_status", "version_evaluated",
                    "package_count", "candidate_count"):
            assert report[key] == raw[key] == report["results"][key]
        assert raw["package_count"] == len(raw["input_packages"])
        assert raw["candidate_count"] == len(raw["candidates"]) == report["results"]["summary"]["total"]
        assert raw["candidates"] == [f["raw"] for f in report["results"]["findings"]]
    return report


def test_query_preserves_old_evidence_and_separates_versions(tmp_path):
    _, data, digest = snapshot(tmp_path)
    source = tmp_path / "requirements.lock"
    source.write_text("# Example\nSPT-SAMPLE==1.2.3\nSPT-SAMPLE==2.0.0\nspt-absent\n", encoding="utf-8")
    new = tmp_path / "files"
    before = {p: sha(p) for p in data.iterdir() if p.is_file()}
    report = run(source, new, data, digest)
    assert before == {p: sha(p) for p in data.iterdir() if p.is_file()}
    assert report["lookup_status"] == "candidates" and report["package_count"] == 3
    # The retired dependency-review image gave this summary and these rows for the same input.
    assert report["results"]["summary"] == dict(critical=0, high=2, medium=2, low=0, info=0, total=4)
    findings = report["results"]["findings"]
    assert len({f["id"] for f in findings}) == 4
    rows = read(new / RAW)["candidates"]
    previous = [
        dict(cve="demo-1", aliases=["sample-alias"], affected_range=RANGES, summary="Synthetic row"),
        dict(cve="demo-2", aliases=[], affected_range=[], summary="No score"),
    ]
    for row, (version, old) in zip(rows, [(v, p) for v in ("1.2.3", "2.0.0") for p in previous], strict=True):
        assert old == {key: row[key] for key in old}
        assert row["package"] == {"ecosystem": "PyPI", "name": "SPT-SAMPLE", "version": version}
        assert row["epss"] == {"score": None, "percentile": None}
        assert row["source_records"] == {"package_source": "fixture", "vulnerability_sources": {
            "nvd": False, "osv": row["cve"] == "demo-1", "ghsa": False, "kev": False}}
        assert row["match_status"] == "candidate" and row["match_basis"] == "package_name"
        assert row["version_evaluated"] is False
    assert [row["input_locator"] for row in rows] == ["line 2", "line 2", "line 3", "line 3"]
    assert rows[0]["affected_range"] == RANGES and rows[0]["package"]["version"] == "1.2.3"
    assert rows[0]["aliases"] == ["sample-alias"] and rows[0]["source_records"]["package_source"] == "fixture"
    assert rows[0]["ecosystem_match"] is True and rows[1]["ecosystem_match"] is False
    assert rows[1]["matched_package"] == {"name": "spt-sample", "ecosystem": "npm"}
    assert findings[0]["severity_basis"] == "cvss" and findings[0]["severity"] == "high"
    assert findings[1]["severity_basis"] == "fallback" and findings[1]["severity"] == "medium"
    assert rows[1]["cvss"]["score"] is None


def test_nested_components_and_unknown_ecosystem(tmp_path):
    _, data, digest = snapshot(tmp_path)
    source = tmp_path / "bom.json"
    source.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "spt-sample", "purl": "pkg:npm/spt-sample", "components": [{"name": "spt-sample"}]},
    ]}), encoding="utf-8")
    out = tmp_path / "out"
    report = run(source, out, data, digest)
    assert report["package_count"] == 2 and report["candidate_count"] == 4
    rows = read(out / RAW)["candidates"]
    assert rows[1]["input_locator"] == "/components/0" and rows[1]["ecosystem_match"] is True
    assert rows[3]["input_locator"] == "/components/0/components/0" and rows[3]["ecosystem_match"] is None


def test_missing_source_cannot_produce_a_candidate(tmp_path):
    index, _, _ = snapshot(tmp_path)
    reader = runpy.run_path(str(ROOT / "scripts/cve-index-smoke.py"))
    with closing(sqlite3.connect(index)) as conn:
        conn.execute("UPDATE packages SET source = '' WHERE cve = 'demo-2'")
        with pytest.raises(ValueError, match="Invalid candidate data"):
            candidates.lookup(conn, reader, candidates.requirements("spt-sample==1.2.3"))


def test_empty_result_requires_an_approved_fresh_snapshot(tmp_path):
    _, data, digest = snapshot(tmp_path, age=30)
    source = tmp_path / "requirements.txt"
    source.write_text("spt-absent  # no matching name\n", encoding="utf-8")
    report = run(source, tmp_path / "empty", data, digest, days=45)
    assert report["lookup_status"] == "no_matches"
    assert report["candidate_count"] == 0 and report["package_count"] == 1
    run(source, tmp_path / "expired", data, digest, error="DATA_STALE")
    run(source, tmp_path / "changed", data, "0" * 64, days=45, error="DATA_MISMATCH")
    run(source, tmp_path / "missing", tmp_path / "absent", digest, error="DATA_MISSING")
    run(source, tmp_path / "invalid", data, digest, days=-1, error="DATA_POLICY")


@pytest.mark.parametrize("name,content,code", [
    ("missing.lock", None, "INPUT_MISSING"),
    ("requirements.txt", b"# Only comments\n", "INPUT_EMPTY"),
    ("broken.txt", b"\xff", "INPUT_INVALID"),
    ("requirements.in", b"spt-sample\nspt-other>=2", "INPUT_UNSUPPORTED"),
    ("bom.json", b'{"bomFormat":"CycloneDX","components":[{"name":"spt-sample"},{}]}', "INPUT_INVALID"),
])
def test_bad_input_never_returns_a_partial_lookup(tmp_path, name, content, code):
    _, data, digest = snapshot(tmp_path)
    source = tmp_path / name
    if content is not None:
        source.write_bytes(content)
    run(source, tmp_path / "out", data, digest, error=code)


@pytest.mark.parametrize("name,content,code", [
    ("bom.json", b'{"bomFormat":"CycloneDX","components":[]}', "INPUT_EMPTY"),
    ("bom.json", b'{"bomFormat":"CycloneDX","components":[],"components":[]}', "INPUT_INVALID"),
    ("bom.json", b'{"bomFormat":"other","components":[]}', "INPUT_UNSUPPORTED"),
    ("bom.csv", b"spt-sample,1.0", "INPUT_UNSUPPORTED"),
])
def test_input_diagnostics(tmp_path, name, content, code):
    source = tmp_path / name
    source.write_bytes(content)
    with pytest.raises(candidates.InputError) as caught:
        candidates.read_input(source)
    assert caught.value.code == code


def guide_block(name, start):
    """Return the one Bash block of a guide that begins with these words."""
    text = (ROOT / "docs/tasks" / name).read_text(encoding="utf-8")
    block, = re.findall(rf"^```bash\n({re.escape(start)}.*?)^```$", text, re.M | re.S)
    return block


def test_the_guide_makes_a_plain_list_from_a_lock_file(tmp_path):
    lock, plain = tmp_path / "in.lock", tmp_path / "plain.txt"
    lock.write_text("""# header
-r other.txt
--index-url https://example.invalid/simple
requests==2.31.0 \\
    --hash=sha256:0a \\
    --hash=sha256:0b
    # via sample
one.line==1.0 --hash=sha256:0c
Django[argon2]==2.2 ; python_version >= "3.8"  # why
wide-range >=5,<6
exact===1.0+local
bare
-e .
""", encoding="utf-8")
    pinned = ROOT / ".github/ci/requirements.txt"
    command = guide_block("file-candidates.md", "sed -E ")
    names = {}
    for source in (lock, pinned):
        with pytest.raises(candidates.InputError):
            list(candidates.requirements(source.read_text(encoding="utf-8")))
        subprocess.run(["bash", "-euo", "pipefail", "-c", command], check=True, timeout=20,
                       env={"PATH": os.environ["PATH"], "lock": str(source), "plain": str(plain)})
        rows = candidates.requirements(plain.read_text(encoding="utf-8"))
        names[source] = [(row["name"], row["version"]) for _, row in rows]
    assert names[lock] == [("requests", "2.31.0"), ("one.line", "1.0"), ("Django", "2.2"),
                           ("wide-range", ""), ("exact", ""), ("bare", "")]
    assert len(names[pinned]) == pinned.read_text(encoding="utf-8").count("==") and all(v for _, v in names[pinned])


def test_the_guide_closes_an_index_that_a_reader_left_open(tmp_path):
    index, data, _ = snapshot(tmp_path)
    today = datetime.now(timezone.utc).date().isoformat()
    # The API opens the index this way. A read-only reader cannot remove its own WAL files.
    with closing(sqlite3.connect(f"{index.as_uri()}?mode=ro", uri=True)) as conn:
        conn.execute("SELECT 1 FROM packages").fetchone()
    assert Path(f"{index}-wal").exists()
    with pytest.raises(candidate_data.SnapshotError, match="checkpoint the index"):
        candidate_data.prepare(index, tmp_path / "again", today, "fixture")
    subprocess.run(["bash", "-euo", "pipefail", "-c", guide_block("file-candidate-data.md", '"${verify_py:?}" -I -c')],
                   check=True, timeout=20, env={"verify_py": sys.executable, "closed_index": str(index)})
    candidate_data.prepare(index, tmp_path / "again", today, "fixture")
    assert (tmp_path / "again/index.sqlite").read_bytes() == (data / "index.sqlite").read_bytes()
