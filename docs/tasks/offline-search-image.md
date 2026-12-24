# Build the search image without a network

A host without internet can build [`spt-search`](../../images/search/README.md)
itself. It needs the base image `spt-tools-base` and the approved
`core-python` wheels. The [testing pack](testing-pack.md#rebuild-or-extend-an-image-without-internet)
has both, with the command. Use this page to move only these two. If you can
move a finished image instead, load that and skip this page.

You need Linux x86-64, Docker with BuildKit, CPython 3.12 with pip, GNU Make
and Git, and the **same trusted SPT checkout** on both sides. Run everything
from the root of the checkout.

## On a connected host

The script downloads only the wheels that the reviewed
[checksum file](../../requirements/py312-wheels.sha256) names, and checks each one.

```bash
set -euo pipefail
work=$(mktemp -d)
python3.12 -I -B scripts/fetch_wheelhouse.py --group core-python "$work/wheels"
make tools-base
docker save -o "$work/base.tar" registry.internal/security-platform/spt-tools-base:latest
(cd "$work" && sha256sum base.tar)
echo "Copy this folder: $work"
```

Take the SHA-256 of `base.tar` to the offline host through a channel that you
trust, not only on the drive. The wheels need no such step: the build compares
them with the checksum file of your checkout.

## On the offline host

```bash
set -euo pipefail
read -rp 'Folder that contains wheels and base.tar > ' drive
read -rp 'Trusted SHA-256 of base.tar > ' digest
printf '%s  %s\n' "$digest" "$drive/base.tar" | sha256sum --check -
docker load -i "$drive/base.tar"
docker build --network=none \
    --build-arg BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest \
    --build-context wheels="$drive/wheels/core-python" \
    -t registry.internal/security-platform/spt-search:latest -f images/search/Dockerfile .
```

The build stops when a wheel is missing, changed or not named in the checksum
file. It needs the builder of the Docker engine itself
(`docker buildx use default`), because another builder does not see the image
that you loaded. `make search SEARCH_WHEELS=...` does the same but first builds
`spt-tools-base` again, which needs the package mirrors.

## Check the image

Run the [file jobs](file-jobs.md) in it, as your own user and without a network.
Every job has a case that must pass and a case that must fail.

```bash
python3.12 tests/containers/qualify_file_jobs.py --engine docker --output "$HOME/spt-check" \
    registry.internal/security-platform/spt-search:latest
```

Then [start the servers](mcp-servers.md). Keep the old image until this passes.
Call `python3` in the image, not `/usr/bin/python3`, which does not have the
packages.
