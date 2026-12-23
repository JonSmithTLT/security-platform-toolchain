# Read an image configuration ID

Change to the directory containing this guide. Run the commands as an
ordinary Linux user with Python 3.12. The reader prints the SHA-256
digest of the exact configuration referenced by one Linux amd64 image
in a Docker archive. That configuration includes the ordered layer
digests. The local image ID reported by an engine may differ.

## Try a known answer

This short Python example creates a synthetic manifest and configuration
in memory and pipes them to the installed SPT reader. It uses no engine,
network or local image. The sample contains no runnable image layers.
Do not load it into an engine.

```bash
set -euo pipefail
python3.12 -I - <<'PY' | python3.12 -I scripts/image_config_id.py
import hashlib
import io
import json
import sys
import tarfile

config = json.dumps({
    "os": "linux", "architecture": "amd64",
    "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "d" * 64]},
}).encode()
digest = hashlib.sha256(config).hexdigest()
print("Expected sha256:" + digest, file=sys.stderr)
name = digest + ".json"
manifest = json.dumps([{"Config": name, "Layers": ["one"]}]).encode()
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
    for path, data in [("manifest.json", manifest), (name, config)]:
        member = tarfile.TarInfo(path)
        member.size = len(data)
        tar.addfile(member, io.BytesIO(data))
PY
```

The second line must match the first line after `Expected `.
An invalid archive can be tested separately with
`python3.12 -I scripts/image_config_id.py </dev/null`. Expect a
nonzero exit and a diagnostic requesting a matching image config.

## Use a real delivery

Start with a trusted single-image Docker archive verified against an
independently supplied archive digest. Set `archive` to its absolute path.

```bash
python3.12 -I scripts/image_config_id.py < "$archive"
```

Compare the entire printed ID with the configuration digest recorded by
the sender. A mismatch means stop and confirm the archive and platform.
This reader checks the referenced configuration. It does not verify
every layer's bytes, establish the sender's identity, load the image or
confirm that the image can run. Keep the archive outside the installed
component. If you add the separate mount probe later, use its own guide
to test your verified local image.
