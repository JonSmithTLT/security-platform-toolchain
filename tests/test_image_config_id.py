"""Single-platform transfer identity across local image stores."""

import hashlib
import io
import json
import tarfile

import pytest

from scripts.image_config_id import identity


def archive(*, classic=False, user="1001", reverse=False, bad=None):
    layers = ["sha256:" + c * 64 for c in "ab"]
    if reverse:
        layers.reverse()
    raw = json.dumps({
        "os": "linux", "architecture": "arm64" if bad == "platform" else "amd64",
        "config": {"User": user}, "rootfs": {"type": "layers", "diff_ids": layers},
    }).encode()
    digest = hashlib.sha256(raw).hexdigest()
    blob = digest + ".json" if classic else "blobs/sha256/" + digest
    manifest = [{"Config": blob, "Layers": ["one"] if bad == "count" else ["one", "two"]}]
    if bad == "several":
        manifest *= 2
    entries = [("manifest.json", json.dumps(manifest).encode())]
    if bad == "duplicate":
        entries *= 2
    if bad != "missing":
        entries.append((blob, raw + b" " if bad == "hash" else raw))
    if classic:
        entries.reverse()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        for path, data in entries:
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    stream.seek(0)
    return stream


def test_comparison_is_independent_of_path_and_member_order():
    expected = identity(archive())
    assert expected == identity(archive(classic=True))
    assert expected != identity(archive(user="65534"))
    assert expected != identity(archive(reverse=True))


@pytest.mark.parametrize("bad", ["platform", "count", "hash", "missing", "duplicate", "several"])
def test_refuse_unusable_archive(bad):
    with pytest.raises((ValueError, KeyError)):
        identity(archive(bad=bad))
