# Build the search image without a network

A host without internet can build [`spt-search`](../../images/search/README.md)
itself. It needs the base image `spt-tools-base` and the approved `core-python`
wheels. If you can move a finished image instead, load that and skip this page.

You need Linux x86-64, Docker with BuildKit, CPython 3.12 with venv and pip,
GNU Make, jq and Git on both sides, and the **same trusted SPT checkout**. Run
everything from the root of the checkout. Take hashes to the
offline host through a channel that you trust, not only on the drive with the
files. If you moved the whole [package archive](../python-wheelhouse.md), you
already have the wheels: use its `py312/core-python` folder in the last step.

## Pack the wheels on a connected host

The script downloads only the wheels that the reviewed
[checksum file](../../requirements/py312-wheels.sha256) names.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "Sender workspace $work"
python3.12 -I -m venv "$work/verify"
py="$work/verify/bin/python"
grep '^packaging==' .github/ci/requirements.txt > "$work/packaging.txt"
"$py" -I -m pip --isolated --no-cache-dir --disable-pip-version-check install \
    --only-binary=:all: --no-deps --require-hashes -r "$work/packaging.txt"
"$py" -I -B scripts/fetch_wheel_inputs.py "$work/inputs" --select runtime
"$py" -I -B scripts/wheel_delivery.py --source "$work/inputs" \
    --delivery "$work/core" --select runtime | tee "$work/core.json"
```

Write down the `sha256` in the JSON result. After a mismatch, fetch again. Do not
make a new checksum from a file that failed.

Save the base image too, unless the offline host has it:

```bash
make tools-base
docker save -o "$work/base.tar" registry.internal/security-platform/spt-tools-base:latest
(cd "$work" && sha256sum base.tar)
```

### Add a domain without resending core

Use a new destination for each transfer. Research only needs
`--select security-research` on both commands. For RAG, supply the approved
[encoding data](https://openaipublic.blob.core.windows.net/encodings/cl100k_base.tiktoken).
The sender checks its SHA-256 against the reviewed value in
[wheel_delivery.py](../../scripts/wheel_delivery.py). Skip these steps if
the receiver only needs the parent.

```bash
"$py" -I -B scripts/fetch_wheel_inputs.py "$work/rag-inputs" --select rag
curl --fail --proto '=https' -o "$work/cl100k_base.tiktoken" \
    https://openaipublic.blob.core.windows.net/encodings/cl100k_base.tiktoken
"$py" -I -B scripts/wheel_delivery.py --source "$work/rag-inputs" \
    --delivery "$work/rag" --select rag --vocabulary "$work/cl100k_base.tiktoken" \
    | tee "$work/rag.json"
```

You can also select multiple groups together. Include `--vocabulary` on
the delivery command exactly when `rag` is selected. Each selection has
the same component identity whether sent together or separately.

## Install and build on the offline host

```bash
set -euo pipefail
umask 077
read -rp 'Folder that contains core and base.tar > ' drive
read -rp 'Trusted SHA-256 of core > ' catalog
read -rp 'Trusted SHA-256 of base.tar > ' digest
root=$(mktemp -d "$HOME/spt-build.XXXXXXXX")/installed
printf '%s  %s\n' "$digest" "$drive/base.tar" | sha256sum --check -
docker load -i "$drive/base.tar"
python3.12 -I -B scripts/spt init "$drive/core" --root "$root" \
    --sha256 "$catalog" --select runtime-wheels
```

Check the preview and type `apply`. Then build from the installed wheels. This
needs the builder of the Docker engine itself (`docker buildx use default`),
because another builder does not see the image that you loaded:

```bash
core=$(python3.12 -I -B scripts/spt status --root "$root" --json \
    | jq -er '.result.active["runtime-wheels"].path')
docker build --network=none \
    --build-arg BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest \
    --build-context wheels="$core/profile/wheels" \
    -t registry.internal/security-platform/spt-search:latest -f images/search/Dockerfile .
```

The build compares every wheel with the checksum file of the checkout. It stops
when one is missing, changed or not named there. `make search SEARCH_WHEELS=...`
does the same but first builds `spt-tools-base` again, which needs the package
mirrors.

## Check the image

Run the [file jobs](file-jobs.md) in it, as your own user and without a network.
Every job has a case that must pass and a case that must fail.

```bash
python3.12 scripts/qualify_file_jobs.py --engine docker --output "$HOME/spt-check" \
    registry.internal/security-platform/spt-search:latest
```

Then [start the servers](mcp-servers.md). Keep the old image until this passes.
Call `python3` in the image, not `/usr/bin/python3`, which does not have the
packages.
