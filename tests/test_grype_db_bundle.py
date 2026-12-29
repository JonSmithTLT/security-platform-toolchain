"""Fetch, import and use a Grype database bundle with a fake listing and a stand-in Grype, offline."""

import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import jobs
import pytest

from scripts import check_smoke_job as smoke


ROOT = Path(__file__).resolve().parents[1]
FETCH = ROOT / "data-bundles/fetch/fetch-grype-db.sh"
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("jq") or not shutil.which("curl"),
    reason="uses the Linux bash, curl and jq interface",
)
GRYPE_VERSION = re.search(r"^ARG GRYPE_VERSION=(\S+)$",
                          (ROOT / "images/scanners/Dockerfile").read_text(encoding="utf-8"), re.M)[1]

# Prints a fixed day for "date -u +%Y-%m-%d" when FAKE_DAY is set.
FAKE_DATE = r"""#!/bin/sh
if [ -n "${FAKE_DAY:-}" ] && [ "$*" = "-u +%Y-%m-%d" ]; then echo "$FAKE_DAY"; exit 0; fi
exec /bin/date "$@"
"""
# A stand-in Grype: "version", "db import" (copies the archive and keeps its
# first line as the build date), "db status" and a scan that finds nothing.
FAKE_GRYPE = r"""#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_LOG"
db="$GRYPE_DB_CACHE_DIR/6"
case "$1 ${2:-}" in
"version ") echo "Application: grype"; echo "Supported DB Schema: ${FAKE_SCHEMA:-6}" ;;
"db import")
    mkdir -p "$db" || exit 1
    head -n 1 "$3" > "$db/built" && cp "$3" "$db/vulnerability.db" || exit 1
    echo '{"digest": "xxh64:0123456789abcdef", "source": "manual import"}' > "$db/import.json" ;;
"db status")
    if [ -f "$db/built" ]; then
        printf '{"schemaVersion": "v6.1.11", "from": "manual import", "built": "%s", "path": "%s", "valid": true}\n' \
            "${FAKE_REPORTED_BUILT:-$(cat "$db/built")}" "$db/vulnerability.db"
    else
        echo '{"schemaVersion": "", "valid": false, "error": "database does not exist"}'; exit 1
    fi ;;
*)
    out=""; prev=""
    for arg in "$@"; do [ "$prev" = --file ] && out=$arg; prev=$arg; done
    echo '{"matches": []}' > "$out" ;;
esac
"""


def built_now():
    return subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"], capture_output=True, text=True,
                          check=True).stdout.strip()


@pytest.fixture
def upstream(tmp_path):
    """A fake listing site. publish() puts a new database on it."""
    site = tmp_path / "upstream"
    site.mkdir()

    def publish(built=None, schema="v6.1.11", checksum=None, name=None, status="active", body=None, **extra):
        built = built or built_now()
        data = (body if body is not None else f"{built}\nfake database built {built}\n").encode()
        name = name or f"vulnerability-db_{schema}_{built}_1797747511.tar.zst"
        if "/" not in name and ".." not in name:
            (site / name).write_bytes(data)
        listing = {"status": status, "schemaVersion": schema, "built": built, "path": name,
                   "checksum": checksum or "sha256:" + hashlib.sha256(data).hexdigest(), **extra}
        (site / "latest.json").write_text(json.dumps(listing), encoding="utf-8")
        return listing, data

    publish.site = site
    return publish


@pytest.fixture
def fetch(tmp_path, upstream):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "date").write_text(FAKE_DATE, encoding="utf-8")
    (bin_dir / "date").chmod(0o700)
    out = tmp_path / "sources"
    home = tmp_path / "home"
    home.mkdir()

    def run(**env):
        settings = {
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "HOME": str(home),
            "SPT_ARTIFACT_CACHE": str(tmp_path / "cache"), "GRYPE_DB_BASE_URL": upstream.site.as_uri(),
            "FETCH_CURL_RETRIES": "0", "LANG": "C.UTF-8",
        }
        settings.update(env)
        return subprocess.run(["bash", str(FETCH), str(out)], cwd=tmp_path, capture_output=True, text=True,
                              timeout=60, env=settings)

    run.out, run.bundle, run.cache = out, out / "grype-db", tmp_path / "cache"
    return run


def leftovers(fetch):
    return [p.name for p in fetch.out.iterdir() if p.name.startswith(".grype-db")]


def test_a_good_archive_becomes_a_bundle(fetch, upstream):
    listing, data = upstream()
    proc = fetch()
    assert proc.returncode == 0, proc.stderr
    bundle = fetch.bundle
    assert (bundle / "vulnerability-db.tar.zst").read_bytes() == data
    assert json.loads((bundle / "latest.json").read_text()) == listing
    manifest = json.loads((bundle / "grype-db-manifest.json").read_text())
    fetched_at = manifest.pop("fetched_at")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", fetched_at)
    assert manifest == {
        "format": "spt.grype-db/1", "archive": "vulnerability-db.tar.zst",
        "archive_sha256": listing["checksum"].split(":")[1], "upstream_archive": listing["path"],
        "built": listing["built"], "schema_version": "v6.1.11", "grype_version": GRYPE_VERSION,
        "listing_url": f"{upstream.site.as_uri()}/latest.json",
    }
    assert json.loads((bundle / "metadata.json").read_text())["source"] == "grype-db"
    check = subprocess.run(["sha256sum", "--check", "SHA256SUMS"], cwd=bundle, capture_output=True, text=True)
    assert check.returncode == 0 and "vulnerability-db.tar.zst: OK" in check.stdout
    assert leftovers(fetch) == []
    assert bundle.stat().st_mode & 0o777 == 0o755, "others can read the bundle to carry it"
    assert any(fetch.cache.iterdir()), "the bundle is cached"


def test_a_bad_checksum_leaves_no_bundle_and_no_cache(fetch, upstream):
    upstream(checksum="sha256:" + "0" * 64)
    proc = fetch()
    assert proc.returncode != 0
    assert "does not match the sha256 in the listing" in proc.stderr
    assert not fetch.bundle.exists() and leftovers(fetch) == []
    assert not fetch.cache.exists() or not any(fetch.cache.iterdir())


def test_a_bad_checksum_keeps_the_last_good_bundle(fetch, upstream):
    _, good = upstream(built="2026-11-20T06:00:00Z")
    assert fetch().returncode == 0
    upstream(checksum="sha256:" + "1" * 64)
    assert fetch().returncode != 0
    assert (fetch.bundle / "vulnerability-db.tar.zst").read_bytes() == good


def test_the_same_listing_on_the_same_day_comes_from_the_cache(fetch, upstream):
    listing, data = upstream()
    assert fetch(FAKE_DAY="2026-12-20").returncode == 0
    (upstream.site / listing["path"]).unlink()
    proc = fetch(FAKE_DAY="2026-12-20")
    assert proc.returncode == 0, proc.stderr
    assert "Dataset cache hit for grype-db" in proc.stdout
    assert (fetch.bundle / "vulnerability-db.tar.zst").read_bytes() == data


def test_a_cache_from_another_day_is_not_reused(fetch, upstream):
    listing, _ = upstream()
    assert fetch(FAKE_DAY="2026-12-20").returncode == 0
    (upstream.site / listing["path"]).unlink()
    proc = fetch(FAKE_DAY="2026-12-21")
    assert proc.returncode != 0, "a cached bundle from another day was reused"
    assert "Dataset cache hit" not in proc.stdout


def test_a_corrupt_cached_archive_is_downloaded_again(fetch, upstream):
    listing, data = upstream()
    assert fetch(FAKE_DAY="2026-12-20").returncode == 0
    # Change the cached archive and its cache checksums, so only the listing's sha256 can tell.
    (entry,) = [p for p in fetch.cache.iterdir() if p.is_dir()]
    (entry / "vulnerability-db.tar.zst").write_bytes(b"changed in the cache")
    sums = subprocess.run("find . -type f ! -name '.spt-*' -print0 | sort -z | xargs -0 sha256sum", shell=True,
                          cwd=entry, capture_output=True, text=True, check=True).stdout
    (entry / ".spt-checksums").write_text(sums, encoding="utf-8")
    proc = fetch(FAKE_DAY="2026-12-20")
    assert proc.returncode == 0, proc.stderr
    assert "the cached Grype database does not match the listing" in proc.stderr
    assert f"Downloading {upstream.site.as_uri()}/{listing['path']}" in proc.stdout
    assert (fetch.bundle / "vulnerability-db.tar.zst").read_bytes() == data
    assert (entry / "vulnerability-db.tar.zst").read_bytes() == data, "the cache entry is stored again"


def test_a_new_database_replaces_the_cached_one(fetch, upstream):
    upstream(built="2026-11-20T06:00:00Z")
    assert fetch(FAKE_DAY="2026-12-20").returncode == 0
    (old,) = [p for p in fetch.cache.iterdir() if p.is_dir()]
    # An entry of another dataset stays.
    other = fetch.cache / ("a" * 64)
    other.mkdir()
    (other / ".spt-manifest.json").write_text(json.dumps({"label": "dataset:osv-db"}), encoding="utf-8")
    listing, data = upstream(built="2026-12-20T06:00:00Z")
    proc = fetch(FAKE_DAY="2026-12-20")
    assert proc.returncode == 0 and "Dataset cache hit" not in proc.stdout
    assert json.loads((fetch.bundle / "grype-db-manifest.json").read_text())["built"] == listing["built"]
    assert (fetch.bundle / "vulnerability-db.tar.zst").read_bytes() == data
    # Only the newest Grype database stays in the cache.
    assert "Removed another Grype database from the cache" in proc.stdout
    entries = sorted(p.name for p in fetch.cache.iterdir())
    assert len(entries) == 2 and other.name in entries and old.name not in entries


def test_a_mirror_address_with_a_password_is_refused(fetch, upstream):
    upstream()
    for address in ("https://user:secret@mirror.example/v6", "https://token@mirror.example/v6"):
        proc = fetch(GRYPE_DB_BASE_URL=address)
        assert proc.returncode == 1 and "must not hold a user name or password" in proc.stderr
        assert "secret" not in proc.stdout + proc.stderr and "token" not in proc.stdout + proc.stderr
        assert not fetch.bundle.exists()


def test_without_the_listing_nothing_comes_from_the_cache(fetch, upstream):
    upstream()
    assert fetch(FAKE_DAY="2026-12-20").returncode == 0
    (upstream.site / "latest.json").unlink()
    proc = fetch(FAKE_DAY="2026-12-20")
    assert proc.returncode != 0 and "Dataset cache hit" not in proc.stdout


@pytest.mark.parametrize("listing,message", [
    ({"name": "../escape.tar.zst"}, "unexpected archive"),
    ({"name": "sub/dir.tar.zst"}, "unexpected archive"),
    ({"name": "db.tar.gz"}, "unexpected archive"),
    ({"checksum": "sha256:ABC"}, "no sha256 checksum"),
    ({"checksum": "md5:" + "0" * 32}, "no sha256 checksum"),
    ({"schema": "v5.0.2"}, "is not schema 6"),
    ({"built": "yesterday"}, "no readable build date"),
    ({"built": "2026-12-20T06:00:00"}, "no readable build date"),
    ({"status": "deprecated"}, "not 'active'"),
])
def test_an_unexpected_listing_is_refused(fetch, upstream, listing, message):
    upstream(**listing)
    proc = fetch()
    assert proc.returncode != 0
    assert message in proc.stderr and "refusing the Grype database listing" in proc.stderr
    assert not fetch.bundle.exists() and leftovers(fetch) == []


def test_a_listing_that_is_not_json_is_refused(fetch, upstream):
    upstream.site.joinpath("latest.json").write_text("<html>not here</html>", encoding="utf-8")
    proc = fetch()
    assert proc.returncode != 0 and "the listing is not JSON" in proc.stderr


def test_the_grype_version_can_be_given(fetch, upstream):
    upstream()
    assert fetch(GRYPE_DB_GRYPE_VERSION="0.125.1").returncode == 0
    assert json.loads((fetch.bundle / "grype-db-manifest.json").read_text())["grype_version"] == "0.125.1"
    proc = fetch(GRYPE_DB_GRYPE_VERSION="latest")
    assert proc.returncode != 0 and "cannot tell the Grype version" in proc.stderr


def test_docker_builds_leave_the_grype_database_out():
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "data-bundles/sources/grype-db/" in ignored and "data-bundles/sources/.grype-db.*/" in ignored


# ── Import on the offline side, then scan ───────────────────────────────────

@pytest.fixture
def offline(tmp_path, installed):
    fake = tmp_path / "fake-bin"
    fake.mkdir()
    (fake / "grype").write_text(FAKE_GRYPE, encoding="utf-8")
    (fake / "grype").chmod(0o700)
    # run-image-scanner asks Syft which files nobody understood: none.
    (fake / "syft").write_text('#!/bin/sh\nprintf "{}" > "${5#*=}"\n', encoding="utf-8")
    (fake / "syft").chmod(0o700)
    db = tmp_path / "db"
    db.mkdir()
    calls = tmp_path / "grype-calls.log"
    path = os.pathsep.join((str(fake), str(tmp_path / "runtime"), str(Path(sys.executable).parent), os.defpath))

    def run(command, bundle, **env):
        settings = {"PATH": path, "GRYPE_DB_CACHE_DIR": str(db), "FAKE_LOG": str(calls), "SPT_LIB": str(tmp_path / "runtime")}
        settings.update(env)
        proc = installed(command, tmp_path / "out", "grype-db-test", check=False, **settings) \
            if command == "run-image-scanner" else subprocess.run(
                [str(tmp_path / "runtime" / command), str(bundle)], capture_output=True, text=True,
                timeout=20, cwd=tmp_path, env={**settings, "PATH": path})
        lines = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
        calls.unlink(missing_ok=True)
        return proc, lines

    run.db, run.out = db, tmp_path / "out"
    return run


def test_an_import_clears_what_a_stopped_one_left_unless_another_runs(fetch, upstream, offline):
    upstream()
    assert fetch().returncode == 0
    left = offline.db / "tmp-v6-import1"
    left.mkdir()
    (left / "vulnerability.db").write_text("half", encoding="utf-8")
    folder = os.open(offline.db, os.O_RDONLY)
    fcntl.flock(folder, fcntl.LOCK_EX)
    proc, calls = offline("import-grype-db", fetch.bundle)
    assert proc.returncode == 1 and "another import is writing" in proc.stderr
    assert left.exists() and not [call for call in calls if call.startswith("db import")]
    os.close(folder)
    assert offline("import-grype-db", fetch.bundle)[0].returncode == 0
    assert not left.exists()


def test_an_import_that_fails_says_why_and_leaves_nothing(fetch, upstream, offline, tmp_path):
    upstream()
    assert fetch().returncode == 0
    grype = tmp_path / "fake-bin/grype"
    grype.rename(tmp_path / "grype")
    grype.write_text(f"""#!/bin/bash
[[ "$1 $2" == "db import" ]] || exec "{tmp_path}/grype" "$@"
mkdir "$GRYPE_DB_CACHE_DIR/tmp-v6-import7"
echo "invalid header" >&2
exit 1
""", encoding="utf-8")
    grype.chmod(0o700)
    # Twice: the lock ends with the import. Not through offline(), which reads the output until every process has closed it.
    environment = {"PATH": os.pathsep.join((str(tmp_path / "fake-bin"), str(tmp_path / "runtime"), str(Path(sys.executable).parent), os.defpath)),
                   "GRYPE_DB_CACHE_DIR": str(offline.db), "FAKE_LOG": str(tmp_path / "calls"), "SPT_LIB": str(tmp_path / "runtime")}
    for number in range(2):
        with open(tmp_path / f"output{number}", "w+", encoding="utf-8") as output:
            code = subprocess.call([str(tmp_path / "runtime/import-grype-db"), str(fetch.bundle)], stdout=subprocess.DEVNULL, stderr=output,
                                   env=environment, timeout=20)
            output.seek(0)
            text = output.read()
        assert code == 1 and "invalid header" in text and "grype db import failed" in text
        assert not list(offline.db.glob("tmp-*"))


def test_import_then_scan_reports_the_archive_checksum(fetch, upstream, offline, tmp_path):
    listing, _ = upstream()
    assert fetch().returncode == 0
    proc, calls = offline("import-grype-db", fetch.bundle)
    assert proc.returncode == 0, proc.stderr
    assert f"Imported: built {listing['built']} (0 days ago), schema v6.1.11" in proc.stdout
    assert any(call.startswith("db import ") for call in calls)
    assert json.loads((offline.db / "grype-db-manifest.json").read_text())["built"] == listing["built"]

    proc, _ = offline("run-image-scanner", None, IMAGE_SCAN_TARGET=str(tmp_path))
    assert proc.returncode == 0, proc.stderr
    job = jobs.scanned(proc, offline.out / "job-report.json")
    smoke.expect(job, status="success", finding_count=0, grype_db_built=listing["built"],
                 grype_db_archive_sha256=listing["checksum"].split(":")[1], grype_db_freshness="ok")


def test_import_refuses_an_archive_that_does_not_match(fetch, upstream, offline):
    upstream()
    assert fetch().returncode == 0
    with open(fetch.bundle / "vulnerability-db.tar.zst", "ab") as archive:
        archive.write(b"changed on the way")
    proc, calls = offline("import-grype-db", fetch.bundle)
    assert proc.returncode == 1
    assert "does not match archive_sha256" in proc.stderr
    assert not any(call.startswith("db import") for call in calls)


def test_import_refuses_another_schema(fetch, upstream, offline):
    upstream()
    assert fetch().returncode == 0
    proc, calls = offline("import-grype-db", fetch.bundle, FAKE_SCHEMA="7")
    assert proc.returncode == 1 and "this Grype reads schema 7" in proc.stderr
    assert not any(call.startswith("db import") for call in calls)


def test_import_checks_the_date_grype_reports(fetch, upstream, offline):
    upstream()
    assert fetch().returncode == 0
    proc, _ = offline("import-grype-db", fetch.bundle, FAKE_REPORTED_BUILT="2020-01-01T00:00:00Z")
    assert proc.returncode == 1 and "Grype reports build date '2020-01-01T00:00:00Z'" in proc.stderr


@pytest.mark.parametrize("target,message", [
    ("", "set GRYPE_DB_CACHE_DIR"),
    ("/nonexistent/db", "is not a folder that this user can write"),
])
def test_import_needs_a_folder_of_your_own(fetch, upstream, offline, target, message):
    upstream()
    assert fetch().returncode == 0
    proc, calls = offline("import-grype-db", fetch.bundle, GRYPE_DB_CACHE_DIR=target)
    assert proc.returncode == 1 and message in proc.stderr and calls == []


def test_import_needs_a_bundle(offline, tmp_path):
    proc, _ = offline("import-grype-db", tmp_path / "missing")
    assert proc.returncode == 1 and "no grype-db-manifest.json" in proc.stderr
