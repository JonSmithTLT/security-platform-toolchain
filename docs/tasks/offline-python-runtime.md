# Build the Python parent after transfer

Use this opt-in path when a disconnected Linux host must **build** the
Python parent. If you only want to run a job, a
ready-built image already contains its runtime. If you just want Python
packages, [install one pack](wheel-components.md) and skip the engine steps.

| Choose on the sender | Install with SPT | What crosses the boundary |
|---|---|---|
| `runtime` | `runtime-wheels` | All 30 core wheels for the retained Python 3.11 parent |
| `security-research` | `research-wheels` | Eight wheels. Supply libmagic and its database on the host |
| `rag` | `rag-wheels` | Ten wheels and the independently checked `cl100k_base` vocabulary |

Each component has its own revision, lock, hash-pinned installation file,
manifest and guide. The [six-wheel reporting component](reporting-component.md)
keeps its existing identity. The new components use experimental catalog
revision 1. The product release and existing installed revisions stay unchanged.

## Prerequisites and trust

Use a trusted copy of the **same source revision** on each build host, with
LF files, no local Make overrides, and no unreviewed changes. Start from the
checkout root. Use Linux x86-64, CPython 3.11 with venv and pip, GNU Make,
Bash, jq and Git. Run as an ordinary user. Use a dedicated local Docker
daemon with its default BuildKit builder and Buildx, or rootless Podman
with user namespaces. Keep the store single-writer and use new tags.
Preflight checks are snapshots. A concurrent writer could move a tag.

The builder needs two local image inputs, the SPT base and CPython 3.11 slim.
The wheel transfer alone cannot reconstruct them. Reserve space for the
unnested archives, loaded layers, intermediate cache and final images.
Confirm source revision, image inputs, hashes, software and data notices
and redistribution rights before transferring. Never take trust values
solely from the drive carrying the payload.

## Prepare wheels on a connected sender

The helper uses PyPI and the reviewed [48 wheel hashes](../../requirements/py311-wheels.sha256).
It accepts binaries for CPython 3.11, Linux x86-64, glibc 2.17 or newer.
It does not resolve new pins. For an approved mirror or existing extracted
files, skip the fetch command and give `--source` the existing py311 root.
It must contain the selected group directories with exactly the approved
wheels. An alternate lock on the drive cannot override these inputs.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "Sender workspace $work"
python3.11 -I -m venv "$work/verify"
py="$work/verify/bin/python"
grep '^packaging==' .github/ci/requirements.txt > "$work/packaging.txt"
"$py" -I -m pip --isolated --no-cache-dir --disable-pip-version-check install \
    --only-binary=:all: --no-deps --require-hashes -r "$work/packaging.txt"
"$py" -I -B scripts/fetch_wheel_inputs.py "$work/inputs" --select runtime
"$py" -I -B scripts/wheel_delivery.py --source "$work/inputs" \
    --delivery "$work/core" --select runtime | tee "$work/core.json"
```

Keep the receipt apart from the kit. The JSON `result` contains the catalog
`sha256`, `launcher_sha256`, `start_sha256`, `profile_sha256.runtime`,
component hashes and `transfer_bytes`. A failed check returns an error and
leaves earlier destinations alone. Request fresh files after any mismatch.
Do not regenerate approvals from the failed download.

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

## Prepare the two image inputs once

Skip this section when both approved images already exist on the receiver.
Use a clean sender store. Here and below choose `docker` or `podman`.
The example uses single-platform Docker archives. The registry tags used
to prepare the inputs can move. Approve the actual full configuration IDs
and archive hashes and record them with the source revision.

```bash
engine=podman
base=localhost/spt-input:batch1
python=docker.io/library/python:3.11-slim
"$engine" build --platform=linux/amd64 -t "$base" -f images/base/Dockerfile .
"$engine" pull --platform=linux/amd64 "$python"
"$engine" save -o "$work/base.tar" "$base"
"$engine" save -o "$work/python.tar" "$python"
"$engine" image inspect --format '{{.Id}} {{.Os}} {{.Architecture}}' "$base" "$python"
(cd "$work" && sha256sum base.tar python.tar)
```

Transfer the `core` directory unchanged, the trusted source snapshot for
the build and, when needed, both image archives. Provide the receipt,
image configuration IDs, source identity and archive hashes through
an independent trusted channel. A receiver installing a later domain only
needs that domain's kit and trusted receipt.

## Restore on the disconnected builder

Use ordinary absolute paths without symlinks or `..` segments. Use a
clean, private installation root and a fresh image store. Keep them
separate from the incoming drive. Disconnect external access. This also
covers registry lookups, which a build's `--network=none` alone cannot
prevent. Work from the verified checkout on the receiving machine.

```bash
set -euo pipefail
umask 077
read -rp 'Transfer directory containing core > ' drive
read -rp 'Trusted core catalog SHA-256 > ' catalog
read -rp 'Trusted runtime profile SHA-256 > ' WHEEL_PROFILE_SHA256
export WHEEL_PROFILE_SHA256
run=$(mktemp -d "$HOME/spt-build.XXXXXXXX")
echo "Keep build evidence and installation under $run"
root="$run/installed"
launcher="$PWD/scripts/spt"
python3.11 -I -B "$launcher" init "$drive/core" --root "$root" \
    --sha256 "$catalog" --select runtime-wheels
```

Check the preview and type `apply` to accept it. You can also follow
[component setup](component-setup.md) for noninteractive plans. Keep the
installation root. To add the RAG example later, use `update` on the
same root with the RAG catalog hash and `--select rag-wheels`. Use the
[installed guide](wheel-components.md) for standalone environments.

```bash
export OFFLINE_ENGINE=podman OFFLINE_TAG=batch1
export OFFLINE_BASE=localhost/spt-input:batch1
export OFFLINE_PYTHON=docker.io/library/python:3.11-slim
read -rp 'Trusted SPT base image configuration ID > ' OFFLINE_BASE_ID
read -rp 'Trusted CPython image configuration ID > ' OFFLINE_PYTHON_ID
export OFFLINE_BASE_ID OFFLINE_PYTHON_ID
# Skip this subshell if both inputs are already loaded and approved.
(
    cd "$drive"
    for name in base python; do
        read -rp "Trusted SHA-256 for $name.tar > " digest
        [[ $digest =~ ^[0-9a-f]{64}$ ]]
        printf '%s  %s.tar\n' "$digest" "$name" | sha256sum --check -
        "$OFFLINE_ENGINE" load -i "$name.tar"
    done
)
```

For the verifier, use the packaging wheel already in the authenticated
core pack. Set `VERIFY_PY` to your trusted CPython 3.11 with packaging
instead if one is already available. The build verifies against the
checkout's core lock and reviewed wheel list again.

```bash
python3.11 -I -B "$launcher" status --root "$root" --json | tee "$run/verified.json"
core=$(jq -er '.result.active["runtime-wheels"].path' "$run/verified.json")
export WHEEL_PROFILE="$core/profile"
python3.11 -I -m venv "$run/verifier"
export VERIFY_PY="$run/verifier/bin/python"
grep '^packaging==' "$WHEEL_PROFILE/requirements.txt" > "$run/packaging.txt"
PIP_CONFIG_FILE=/dev/null "$VERIFY_PY" -I -m pip --isolated --disable-pip-version-check \
    --no-cache-dir install --no-index --no-deps --require-hashes --only-binary=:all: \
    --find-links "$WHEEL_PROFILE/wheels" -r "$run/packaging.txt"
make -s python-runtime-offline | tee "$run/build.json"
```

The builder rejects an existing output tag, wrong platform, wrong input
ID, missing wheel or mismatched profile. It uses a temporary context and
the engine's bundled frontend. An intermediate scratch stage can stay
in the build cache. The parent retains installed packages and two receipts
under `/usr/local/share/spt/python-runtime`. It runs as `spt`, UID/GID
1001:1001. Its own checks cover imports, pip consistency, SSL and SQLite FTS5.

## Prove the parent and its jobs

Use the build above and an unused output path. Run from
the checkout as the receiving user. The verifier uses full image IDs from
your local receipt. It runs the image with pulls and networking disabled.
The default user check comes before the writable mount mapping. Docker
uses the caller's UID/GID for outputs. Rootless Podman uses keep-id
mapping to 1001:1001. Use a writable local filesystem with matching
ownership and SELinux support where applicable.

```bash
python3.11 -I -B scripts/qualify_python_runtime.py --engine "$OFFLINE_ENGINE" \
    --build-receipt "$run/build.json" --profile-sha256 "$WHEEL_PROFILE_SHA256" \
    --output "$run/qualification" --defer-symbolic
jq '{status, stage, symbolic, jobs: (.checks | keys)}' "$run/qualification/qualification.json"
```

Expect `status=ok`, `stage=complete` and `symbolic=legacy-hold`. Inspect
`checks["profile/python-runtime"].installed_versions` for the complete
interpreter inventory. The image must retain the core versions, imports,
profile identity, FTS5 and default user. The harness checks the exit code
and the results of each job.

| Job | Positive and negative evidence |
|---|---|
| `validate` file job | Valid report, then an invalid status with the expected finding, for one file and for a complete job |
| The image's own report and manifest commands | Accept a valid status and refuse an invalid one |
| `convert` file job | Converted record and SARIF rule, then malformed input |
| `eval` file job | A matching file, a failed content assertion and an empty case file |
| `diff` file job | Two commits, local changes and a missing commit |
| `export`, `index` and `query` file jobs | Reopen a cited sentence and version, an empty result, a wrong digest and an empty folder |
| `candidates` file job | A match in a small snapshot, then a wrong snapshot digest |
| `inventory` and `verify` file jobs | Record and verify two files, then a changed file |

The file jobs run inside the parent itself, from a read-only copy of
their files in the checkout. See [file jobs](file-jobs.md).

The other Make consumer, `symbolic`, installs more OS and Python packages
on a connected builder. It stays on its existing route. Its availability
after a new build remains unqualified. A separate compatibility check
requires a child built from this same staged parent with both receipts.
For that child only, replace `--defer-symbolic` with `--symbolic ID`
using its full local ID without the `sha256:` prefix. This checks imports
and the missing-input diagnostic only. The original parent has no receipts.
The check refuses the image from `make symbolic`. That image does not come
from this staged parent, and it uses CPython 3.12.

## Recovery and extraction

On failure, inspect the JSON error and last stage. Retain the build log, choose a new tag and rerun after
addressing the cause. Use the previous verified image IDs until all checks
pass. Keep the earlier environment when replacing a domain. `spt rollback`
covers the previous file selection only. It cannot undo an image load,
tag, environment installation or any job's output.

For tools that accept directories, use the selected component's
`profile/wheels` and `requirements/py311/<group>.lock`. The hashed input for
pip is `profile/requirements.txt`. The full
[wheelhouse image](../../images/python-wheelhouse-py312/README.md) holds
CPython 3.12 wheels under `/wheelhouse/py312`. Do not mix them with this
parent. `make python-runtime` uses them for its own CPython 3.12 image.
