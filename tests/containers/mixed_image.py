"""Write an image as `docker save` of Docker 29 does, with one layer as plain tar and the next one compressed: a loaded image, and what was built on it.

Usage: mixed_image.py FILE. The first layer has requests 2.31.0, and the second one urllib3 1.26.0.
"""

import gzip
import hashlib
import io
import json
import sys
import tarfile


def packed(files):
    """A tar archive of {name: bytes}."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, data in files.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return raw.getvalue()


def image():
    """{name: bytes} of the archive. It has the form of Docker, in manifest.json, and that of OCI, in index.json."""
    layers = [packed({f"usr/lib/python3.12/site-packages/{name}-{version}.dist-info/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode()})
              for name, version in (("requests", "2.31.0"), ("urllib3", "1.26.0"))]
    blobs, oci = {}, "application/vnd.oci.image"

    def kept(data, kind):
        digest = hashlib.sha256(data).hexdigest()
        blobs[f"blobs/sha256/{digest}"] = data
        return {"mediaType": f"{oci}.{kind}", "digest": f"sha256:{digest}", "size": len(data)}
    config = kept(json.dumps({"architecture": "amd64", "os": "linux", "config": {}, "rootfs": {"type": "layers", "diff_ids": [f"sha256:{hashlib.sha256(one).hexdigest()}" for one in layers]}}).encode(), "config.v1+json")
    rows = [kept(layers[0], "layer.v1.tar"), kept(gzip.compress(layers[1], mtime=0), "layer.v1.tar+gzip")]
    manifest = kept(json.dumps({"schemaVersion": 2, "mediaType": f"{oci}.manifest.v1+json", "config": config, "layers": rows}).encode(), "manifest.v1+json")
    place = "blobs/sha256/{}".format
    return {**blobs, "index.json": json.dumps({"schemaVersion": 2, "manifests": [manifest]}).encode(), "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
            "manifest.json": json.dumps([{"Config": place(config["digest"][7:]), "RepoTags": ["sample:1"], "Layers": [place(row["digest"][7:]) for row in rows]}]).encode()}


if __name__ == "__main__":
    with open(sys.argv[1], "wb") as file:
        file.write(packed(image()))
