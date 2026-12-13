"""Check the packaged example against a small, synthetic local index."""

import json
import runpy
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples/cve-index-smoke/requirements.txt"


def test_example_queries_preserve_versions(tmp_path):
    # The fixture is query data. Never install it to run this test.
    expected = dict(
        line.split("==") for line in FIXTURE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    )
    assert set(expected) == {"django", "requests", "urllib3"}
    assert all(expected.values())
    db = tmp_path / "example.sqlite"
    init_db = runpy.run_path(str(ROOT / "scripts/build-cve-index.py"))["init_db"]
    with closing(sqlite3.connect(db)) as conn:
        init_db(conn)
        for name in [*expected, "unrelated"]:
            conn.execute(
                "INSERT INTO packages VALUES (?, ?, ?, ?, ?)",
                ("PyPI", name, f"synthetic-{name}", "fixture", "[]"),
            )
        conn.commit()

    subprocess.run(
        [
            sys.executable, str(ROOT / "scripts/cve-index-smoke.py"),
            "--index", str(db), "--fixture", str(FIXTURE), "--out-dir", str(tmp_path),
        ],
        check=True, timeout=15,
    )
    output = json.loads((tmp_path / "enrichment-candidate.json").read_text(encoding="utf-8"))
    rows = output["enrichment_candidates"]
    assert len(rows) == len(expected)
    assert {x["package"]["name"]: x["package"]["version"] for x in rows} == expected
    assert all(x["cve"] == f"synthetic-{x['package']['name']}" for x in rows)
