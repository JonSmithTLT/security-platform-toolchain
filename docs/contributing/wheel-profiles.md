# Transfer one CPython 3.11 wheel profile

Use [wheel_profile.py](../../scripts/wheel_profile.py) to copy a selected set
of already acquired wheels for an offline install. Each run makes one
independent folder. The existing [carrier and Make commands](../../images/python-wheelhouse-py311/README.md)
continue to deliver the full catalog.

| Profile | Source group | Example task and other inputs |
|---|---|---|
| `reporting` | Six pins in [core-python.lock](../../requirements/py311/core-python.lock) | Validate an SPT job report with jsonschema. This selection excludes the broader report rendering and pipeline tools. |
| `security-research` | All of [security-research-python.lock](../../requirements/py311/security-research-python.lock) | Classify a text sample. Provide the native libmagic library and its database on the receiver. |
| `rag` | All of [rag-light.lock](../../requirements/py311/rag-light.lock) | Rank passages locally with BM25. Tokenization also needs separately provisioned encoding data. |

## Prepare the verifier

Use Bash, Linux x86-64 and CPython 3.11 with pip and venv. Start at the
same trusted source revision on both sides. The source lock digest uses
LF line endings so a CRLF checkout gives the same identity. Transfer the
generated profile byte for byte, including the generated text files.
The verifier needs the `packaging` wheel. The [CI environment](../ci.md#reproduce-locally)
already includes it. To support a clean receiver, put the one pinned
wheel in a separate directory on the connected builder.

```bash
set -eu
tools=$(mktemp -d)
grep '^packaging==' .github/ci/requirements.txt > "$tools/packaging.txt"
test "$(wc -l < "$tools/packaging.txt")" -eq 1
python3.11 -I -m pip --isolated --disable-pip-version-check --no-cache-dir download \
  --only-binary=:all: --require-hashes --no-deps -d "$tools" -r "$tools/packaging.txt"
```

Transfer `$tools` separately from the selected data. On each machine,
set `tools` to that directory. Derive the approved hash from your trusted
source tree. Run this block offline to prepare a fresh verifier and
keep `verify_py` in the same shell for the commands below.

```bash
set -eu
bootstrap=$(mktemp -d)
grep '^packaging==' .github/ci/requirements.txt > "$bootstrap/packaging.txt"
test "$(wc -l < "$bootstrap/packaging.txt")" -eq 1
python3.11 -m venv "$bootstrap/env"
verify_py="$bootstrap/env/bin/python"
"$verify_py" -I -m pip --isolated --disable-pip-version-check --no-cache-dir install \
  --no-index --only-binary=:all: --require-hashes --no-deps \
  --find-links "${tools:?}" -r "$bootstrap/packaging.txt"
```

## Assemble

Set `PY311_ROOT` to the local `python-wheels/py311` directory with the
[fetcher's layout](../../data-bundles/fetch/fetch-python-wheels.sh), or to
a separate folder with just the selected group. For example, the reporting
wheels go directly under `$PY311_ROOT/core-python/`. You may supply the whole
pinned core group or just the six wheels for attrs, jsonschema,
jsonschema-specifications, referencing, rpds-py and typing-extensions.
Other groups are ignored. Avoid running the fetcher as a preparation step
on a reviewed checkout because it regenerates locks.

Set `APPROVED_SUMS` to an independently approved copy of `SHA256SUMS`.
Each line contains a lowercase SHA-256, two spaces and `group/filename.whl`.
The lock supplies exact versions. The approved list supplies the expected
bytes. Generating fresh checksums from unverified files cannot establish
their origin.

```bash
profile=reporting
out=$(mktemp -d)
"$verify_py" -I scripts/wheel_profile.py assemble "$profile" "${PY311_ROOT:?}" \
  "${out:?}/$profile" --checksums "${APPROVED_SUMS:?}"
```

On success the command prints JSON with `profile` and `manifest_sha256`.
Transfer the entire `$out/$profile` folder. Deliver the approved digest through
a separate trusted channel. The folder contains only `wheels/`, hashed
`requirements.txt` and `wheel-profile.json`. The manifest binds the target,
profile, source lock digest, install file digest, wheel names, sizes and hashes.
Use a fresh destination outside the inputs under a trusted, single-writer
parent. Failed validation leaves the destination unpublished.

## Verify and install

On the receiver set `profile` to the chosen name, `folder` to the transferred
profile directory and `digest` to its independently supplied manifest SHA-256.
Keep the files stable and read-only. Use a network-isolated Linux environment
with CPython 3.11, venv support, pip and any required system libraries. Run
this block once per profile. It creates a fresh environment and stops on the
first failing check.

```bash
(
  set -eu
  "$verify_py" -I scripts/wheel_profile.py verify "$profile" "$folder" --manifest-sha256 "$digest"
  work=$(mktemp -d)
  python3.11 -m venv "$work/env"
  py="$work/env/bin/python"
  "$py" -I -m pip --isolated --disable-pip-version-check --no-cache-dir install \
    --no-index --only-binary=:all: --require-hashes --find-links "$folder/wheels" \
    -r "$folder/requirements.txt"
  "$py" -I -m pip --isolated --disable-pip-version-check check
  "$py" -I - "$profile" "$folder/requirements.txt" <<'PY'
import json
import re
import sys
from importlib.metadata import distributions
from pathlib import Path

profile, requirements = sys.argv[1:]
expected = {line.split()[0] for line in Path(requirements).read_text().splitlines()}
installed = set()
for package in distributions():
    name = re.sub(r"[-_.]+", "-", package.metadata["Name"]).lower()
    if name not in {"pip", "setuptools", "wheel"}:
        installed.add(f"{name}=={package.version}")
assert installed == expected, installed ^ expected

if profile == "reporting":
    from jsonschema import Draft7Validator
    validator = Draft7Validator(json.loads(Path("schemas/job-report.schema.json").read_bytes()))
    for case in ("valid", "invalid"):
        path = Path("examples/validate-job-report") / case / "job-report.json"
        assert validator.is_valid(json.loads(path.read_bytes())) == (case == "valid")
elif profile == "security-research":
    import magic
    assert magic.from_buffer(b"Example text for file identification.\n", mime=True) == "text/plain"
elif profile == "rag":
    from rank_bm25 import BM25Okapi
    passages = ["north station", "weather alert", "harbor tide"]
    scores = BM25Okapi([text.split() for text in passages]).get_scores(["weather"])
    assert passages[scores.argmax()] == "weather alert"
print(profile, "sample passed", sys.executable)
PY
)
```

A successful check prints the profile and the installed interpreter path.
For a failure check use the following with the same working directory and
variables. Expect exit 1 and a message about the approved digest.

```bash
if "$verify_py" -I scripts/wheel_profile.py verify "$profile" "$folder" \
    --manifest-sha256 "$(printf '%064d' 0)"; then
  echo "Unexpected acceptance of the wrong digest" >&2
  exit 1
else
  test "$?" -eq 1
fi
```

Failures leave prior profiles alone. Use a new folder for a replacement and
retain the previous verified folder and digest until its replacement passes.
The verifier checks exact files, natively compatible or pure Python wheel tags
for the `manylinux_2_17_x86_64` baseline and the wheel's declared package,
version and Python requirement. Run the install and task on each actual target
to test the dependency closure, native libraries and runtime behavior.

The RAG sample exercises local ranking. For tokenization, provision the
approved vocabulary for the chosen encoding, set `TIKTOKEN_CACHE_DIR` and
test that encoding with the network disabled. Model weights, embedding
services and search indexes are outside these wheel profiles.

For fast source checks use `python3.11 -m pytest -q tests/test_wheel_profile.py`.
The fixtures contain synthetic wheel metadata. Only a real install exercises
the packages.
