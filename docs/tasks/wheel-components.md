# Use a verified Python pack

After setup, use the installed directory for the task you chose. The files are
inputs. Setup leaves your system Python, container engine and project alone.
Use Linux x86-64, glibc 2.28 or newer, such as
Rocky Linux 8, and CPython 3.12 with venv and pip. An environment made from
version 1 of a pack uses CPython 3.11. Keep it until the new one passes.

| Component | What it gives you | First check |
|---|---|---|
| `runtime-wheels` | The complete core lock for the `spt-search` image, including transitive dependencies | Check a JSON schema, then build the image if needed |
| `research-wheels` | A separate research environment | Identify known text with the system libmagic library and file database |
| `rag-wheels` | Local ranking, tokenization and the approved `cl100k_base` vocabulary | Rank three passages and round-trip text without a network connection |

## Install one selection

Keep your trusted launcher and the same installation root. Use the root and
component ID from setup. Run in Bash with jq. Choose a **new** environment
outside the installed files each time. This keeps rollback possible even
when packages in two selections require different versions.

```bash
set -euo pipefail
umask 077
read -rp 'Path to verified spt launcher > ' launcher
read -rp 'SPT installation root > ' root
read -rp 'Component ID > ' id
status=$(python3.12 -I -B "$launcher" status --root "$root" --json) \
    || { printf '%s\n' "$status" >&2; exit 1; }
pack=$(jq -er --arg id "$id" '.result.active[$id].path' <<<"$status")
case "$id" in runtime-wheels|research-wheels|rag-wheels) ;; *) exit 1 ;; esac
envdir=$(mktemp -d "$HOME/spt-python.XXXXXXXX")
python3.12 -I -B -m venv "$envdir"
py="$envdir/bin/python"
export PIP_CONFIG_FILE=/dev/null
"$py" -I -B -m pip --isolated --no-cache-dir --disable-pip-version-check install \
    --no-index --only-binary=:all: --require-hashes \
    --find-links "$pack/profile/wheels" -r "$pack/profile/requirements.txt"
"$py" -I -B -m pip --isolated --disable-pip-version-check check
echo "Keep the environment at $envdir"
```

## Check a known answer

Keep the same shell. Disable external networking. The RAG check copies the
verified vocabulary into the environment so the library can use its own
writable cache. A missing or damaged vocabulary must be restored before use.

```bash
if [[ $id == rag-wheels ]]; then
    cache_filename=9b5ad71b2ce5302211f9c61530b329a4922fc6a4
    export TIKTOKEN_CACHE_DIR="$envdir/encodings"
    install -D -m 0600 "$pack/vocabulary/$cache_filename" "$TIKTOKEN_CACHE_DIR/$cache_filename"
fi
"$py" -I -B - "$id" <<'PY'
import sys
if sys.argv[1] == "runtime-wheels":
    from jsonschema import Draft202012Validator
    check = Draft202012Validator({"type": "integer"})
    assert check.is_valid(7) and not check.is_valid("7")
elif sys.argv[1] == "research-wheels":
    import magic
    assert magic.from_buffer(b"Plain text from a field notebook.\n", mime=True) == "text/plain"
elif sys.argv[1] == "rag-wheels":
    import tiktoken
    from rank_bm25 import BM25Okapi
    rows = ["ferry schedule", "weather alert", "north station"]
    scores = BM25Okapi([row.split() for row in rows]).get_scores(["weather"])
    assert rows[scores.argmax()] == "weather alert"
    enc = tiktoken.get_encoding("cl100k_base")
    assert enc.decode(enc.encode(rows[1])) == rows[1]
print(sys.argv[1], "passed")
PY
```

Expect `passed`. In a later shell, set `envdir` to the printed directory.
For RAG, also run `export TIKTOKEN_CACHE_DIR="$envdir/encodings"` before
using the tokenizer. For a missing libmagic, provide your platform's library
and file database, then retry. For a hash or status failure stop, request
a fresh verified transfer and use a new environment. Do not add indexes
to fill gaps. This check provides neither a model nor a search service.

## Use the core pack in a build or an existing tool

To build the `spt-search` image without a network, use the matching trusted
source checkout, its `docs/tasks/offline-search-image.md` instructions and a
local `spt-tools-base` image. The profile directory is `$pack/profile`. The source
lock is under `$pack/requirements/py312`. Programs accepting a flat wheel
directory can use `$pack/profile/wheels` directly. Use the generated
`profile/requirements.txt` for hashed installation.

An existing selection can receive another domain with `spt update`. Check
the plan, rerun `status` and use the new path. `spt rollback` restores the
previous file selection when available. It leaves images and environments
alone. Keep earlier tags and environment paths until you have checked
the replacement. Never modify installed files in place.

Retain the SPT LICENSE and dependency notices. Check redistribution rights
for the individual wheels and any accompanying data before sending them on.
