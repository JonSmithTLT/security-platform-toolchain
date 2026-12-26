"""Fetch the OSV data from a stand-in for its site, without internet."""

import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from scripts import testing_pack


ROOT = Path(__file__).resolve().parents[1]
FETCH = ROOT / "data-bundles/fetch/fetch-osv-db.sh"
pytestmark = pytest.mark.skipif(sys.platform != "linux" or not shutil.which("curl"), reason="uses the Linux bash and curl")


def database(text):
    content = io.BytesIO()
    with zipfile.ZipFile(content, "w") as archive:
        archive.writestr("SPT-TEST-0001.json", json.dumps({"id": "SPT-TEST-0001", "summary": text}))
    return content.getvalue()


@pytest.fixture
def site(tmp_path):
    """publish() puts the data of one ecosystem on the site."""
    root = tmp_path / "site"

    def publish(ecosystem, content):
        folder = root / ecosystem
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "all.zip").write_bytes(content if isinstance(content, bytes) else database(content))

    publish.root = root
    return publish


@pytest.fixture
def fetch(tmp_path, site):
    (tmp_path / "home").mkdir()

    def run(ecosystems="", **env):
        settings = {"PATH": os.environ["PATH"], "HOME": str(tmp_path / "home"), "SPT_ARTIFACT_CACHE": str(tmp_path / "cache"),
                    "OSV_BUCKET_URL": site.root.as_uri(), "OSV_ECOSYSTEMS": ecosystems, "FETCH_CURL_RETRIES": "0", "LANG": "C.UTF-8"}
        return subprocess.run(["bash", str(FETCH), "sources"], cwd=tmp_path, capture_output=True, text=True, timeout=60,
                              env=settings | env)

    run.data = tmp_path / "sources/osv"
    return run


def summary(fetch, ecosystem):
    with zipfile.ZipFile(fetch.data / "osv-scanner" / ecosystem / "all.zip") as archive:
        return json.loads(archive.read("SPT-TEST-0001.json"))["summary"]


def files(folder):
    return {str(path.relative_to(folder)): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


def test_a_repeated_fetch_gets_the_new_data(fetch, site):
    site("PyPI", "first")
    site("Rocky Linux", "rocky")
    done = fetch("Rocky Linux,PyPI")
    assert done.returncode == 0, done.stderr
    assert (summary(fetch, "PyPI"), summary(fetch, "Rocky Linux")) == ("first", "rocky")
    assert json.loads((fetch.data / "metadata.json").read_text())["source"] == "osv"
    check = subprocess.run(["sha256sum", "--check", "SHA256SUMS"], cwd=fetch.data, capture_output=True, text=True)
    assert check.returncode == 0 and check.stdout.count(": OK") == 3
    testing_pack.check_osv(fetch.data)
    assert fetch.data.stat().st_mode & 0o777 == 0o755
    site("PyPI", "second")
    assert fetch("Rocky Linux,PyPI").returncode == 0
    assert summary(fetch, "PyPI") == "second"


@pytest.mark.parametrize("broken", [None, b"<html>not a zip</html>"])
def test_an_incomplete_fetch_fails_every_time_and_keeps_the_last_good_data(fetch, site, broken):
    site("PyPI", "first")
    assert fetch("PyPI").returncode == 0
    before = files(fetch.data)
    site("PyPI", "second")
    if broken:
        site("npm", broken)
    for _ in range(2):
        done = fetch("PyPI,npm")
        assert done.returncode == 1 and "Not fetched: npm\n" in done.stderr, done
        assert files(fetch.data) == before
        assert [path.name for path in fetch.data.parent.iterdir()] == ["osv"]


def test_a_first_fetch_that_fails_leaves_nothing(fetch, site):
    site("PyPI", "first")
    assert fetch("PyPI,npm").returncode == 1
    assert list(fetch.data.parent.iterdir()) == []


def test_fewer_ecosystems_replace_the_folder(fetch, site):
    site("PyPI", "python")
    site("npm", "node")
    assert fetch("PyPI,npm").returncode == 0
    assert fetch("npm").returncode == 0
    assert [path.name for path in (fetch.data / "osv-scanner").iterdir()] == ["npm"]


def test_without_a_choice_it_takes_the_list_of_the_site(fetch, site):
    site("PyPI", "python")
    site("npm", "node")
    # The last line has no line break.
    (site.root / "ecosystems.txt").write_text("PyPI\nnpm")
    assert fetch().returncode == 0
    assert (summary(fetch, "PyPI"), summary(fetch, "npm")) == ("python", "node")
    (site.root / "ecosystems.txt").write_text("")
    done = fetch()
    assert done.returncode == 1 and "Not fetched: every ecosystem" in done.stderr
    assert summary(fetch, "npm") == "node"


@pytest.mark.parametrize("code,content,good", [(0, "scanned", True), (1, "scanned", True), (0, None, False), (0, b"cut off", False),
                                               (127, "scanned", False)])
def test_the_scanner_mode_replaces_the_data_only_with_usable_data(fetch, site, tmp_path, code, content, good):
    site("PyPI", "first")
    assert fetch("PyPI").returncode == 0
    before = files(fetch.data)
    programs = tmp_path / "programs"
    programs.mkdir()
    save = ""
    if content:
        (programs / "new.zip").write_bytes(content if isinstance(content, bytes) else database(content))
        save = f"""folder="$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scanner/PyPI"; mkdir -p "$folder"; cp '{programs}/new.zip' "$folder/all.zip"\n"""
    (programs / "osv-scanner").write_text(f"#!/bin/sh\n{save}exit {code}\n")
    (programs / "osv-scanner").chmod(0o700)
    done = fetch(OSV_FETCH_MODE="scanner", PATH=f"{programs}{os.pathsep}{os.environ['PATH']}")
    assert (done.returncode == 0) == good, done
    assert summary(fetch, "PyPI") == ("scanned" if good else "first")
    assert good or files(fetch.data) == before
    assert [path.name for path in fetch.data.parent.iterdir()] == ["osv"]


@pytest.mark.parametrize("stop", ["exit 1", "kill -TERM $PPID; sleep 1; exit 1"])
def test_a_stop_between_the_last_two_moves_puts_the_old_data_back(fetch, site, tmp_path, stop):
    site("PyPI", "first")
    assert fetch("PyPI").returncode == 0
    before = files(fetch.data)
    site("PyPI", "second")
    programs = tmp_path / "programs"
    programs.mkdir()
    # The second move stops. The others work.
    (programs / "mv").write_text(f"""#!/bin/sh
echo x >> '{tmp_path}/moves'
if [ "$(wc -l < '{tmp_path}/moves')" -eq 2 ]; then {stop}; fi
exec {shutil.which("mv")} "$@"
""")
    (programs / "mv").chmod(0o700)
    assert fetch("PyPI", PATH=f"{programs}{os.pathsep}{os.environ['PATH']}").returncode != 0
    assert files(fetch.data) == before
    assert [path.name for path in fetch.data.parent.iterdir()] == ["osv"]
