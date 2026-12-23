# Check the headless Ghidra reader offline

Use this **opt-in candidate** to verify the selected Ghidra, JDK and
Python bridge, then import a small local program in a disposable project.
It replaces the retired `ghidra-base`, `ghidra-exporter` and `ghidra-mcp`
images. The commands below use Bash and rootless Podman on Linux x86-64.
For a saved server program, complete the local checks first and then
use the [server and MCP walkthrough](ghidra-server.md). The default MCP
session offers six tools. Use [`mcp --with-data`](ghidra-data.md) to add
`defined_data` and `struct_layout` for comparisons across two handles.
For an unattended read of a complete listing, use the
[saved-program export](ghidra-export.md).
For local binary batch analysis, allowlisted post-scripts, and guardrailed
local-only `headless`/`bridge` analyst modes (with Ghidra Server writes
forbidden), see [local Ghidra workflows](ghidra-local.md).
For an experimental, resumable export of everything about a local
or saved program, see [verbose export](ghidra-verbose-export.md).

## Moving from v0.1.2

This pilot adds a separate reader. Keep the previously accepted tags,
inputs and invocation for rollback. The following compares commands
in the [v0.1.2 source](https://github.com/JonSmithTLT/security-platform-toolchain/tree/v0.1.2)
with the candidate. It does not certify an old transferred archive.

| Previous job | Candidate path | What stays separate |
|---|---|---|
| [ghidra-base](https://github.com/JonSmithTLT/security-platform-toolchain/blob/v0.1.2/images/ghidra-base/Dockerfile#L12-L31) with the Java 21 runtime | `doctor` checks a full Temurin JDK and Ghidra from one selectable profile. | [Run `analyzeHeadless` directly](../../MIGRATING-1.0.md#run-your-own-ghidra-script) for your own scripts. |
| [ghidra-mcp](https://github.com/JonSmithTLT/security-platform-toolchain/blob/v0.1.2/Makefile#L12-L15) with 12.0.4 and MCP 5.5.0 | The initial profile selects 12.2, Temurin 25.0.5.1+2 and MCP 7.1.0. Use `mcp` for six typed, read-only operations. | Rediscover tools and update clients explicitly. No desktop or writing tools are forwarded. |
| [ghidra-exporter](https://github.com/JonSmithTLT/security-platform-toolchain/blob/v0.1.2/images/ghidra-exporter/Dockerfile#L21-L25) for local batch jobs | `export` captures the listed functions of one saved server program. `describe` reads local import metadata. | `analyze` and `run-script` do the [local jobs](ghidra-local.md). |

Two MCP 5.5.0 problems drove the move. In headless mode, its
`open_program` and `list_project_files` tools needed a desktop, so the
old image could not open a saved server program. It could also put an
error inside a string result without setting `isError`. The reader uses 7.1.0 and a [strict decoder](../contributing/ghidra-results.md#decide-whether-the-data-can-be-used).

## Start with a transferred image

The sender supplies an OCI archive, `reader.json`, `temperature.c`,
the [Linux access probe](linux-container-access.md), source files for
[offline listing search](ghidra-export.md#search-that-exact-listing-offline),
the operating guides and `SHA256SUMS`. Work in the `delivery` directory.
Verify the digest of `SHA256SUMS` through a trusted channel before using
it to check the files. Use Python 3.12 on the receiver to
read the build record. The example needs a C compiler on the
host. If the sender includes a trusted, precompiled `temperature` file,
use it in place of the `cc` command.

```bash
set -euo pipefail
sha256sum --check SHA256SUMS
podman load -i reader.tar
image=$(python3.12 -c 'import json; print(json.load(open("reader.json"))["tag"])')
expected=$(python3.12 -c 'import json; print(json.load(open("reader.json"))["image_id"])')
actual=$(podman image inspect --format '{{.Id}}' "$image")
test "${actual#sha256:}" = "${expected#sha256:}"
python3.12 scripts/check_runtime_mounts.py --engine podman --mode mapped --parent "$PWD" "$image"
local_run=(podman run --rm --pull=never --network=none --read-only
  --userns=keep-id:uid=1001,gid=1001 --cap-drop=ALL
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m)
"${local_run[@]}" "$image" doctor
```

The probe should report `owner_matches`, `reopened` and `deleted` as true.
Repeat it with `--parent` pointing to each intended data filesystem.
For standard Linux Docker, use the [Docker launch and archive instructions](linux-container-access.md#use-the-exact-flags-that-passed)
throughout, including in the probe. A separate `doctor` result should
have `status` equal to `ok`. Compare
`result.profile_sha256` with `reader.json`. The first 24 characters
of `result.build_sha256` should match the tag suffix. Check the exact Ghidra,
Temurin, Python and MCP versions and the wheel count. Compare the UID
and GID with the probe's container IDs. Expect 1001:1001 for mapped
Podman and the host user's numeric IDs for the Docker host launch.
The command checks the installed compiler, JAR, classpath groups, Python
packages and the bridge CLI help. Server compatibility needs its own test.

```bash
sample=$(mktemp -d)
cc -O0 -g -o "$sample/temperature" temperature.c
sha256sum "$sample/temperature"
"${local_run[@]}" -v "$sample:/sample:ro,Z" "$image" describe /sample/temperature
```

Expect `name` equal to `temperature`, the printed SHA-256, processor
`x86` and `analysis` equal to `disabled`. The function count is what
Ghidra sees immediately on import and varies with compiler and flags.
The reader does not execute the program. It copies one regular file of
1 byte to 16 MiB, disables automatic analysis, runs the packaged metadata
script and discards the project. Allow 90 seconds for the launcher.
Use a dedicated directory for `:Z` since Podman can relabel it.

Try a missing filename. Expect exit 1 with `status` equal to `error`,
`result` equal to `null` and `error.code` equal to `import_failed`.

```bash
if "${local_run[@]}" -v "$sample:/sample:ro,Z" "$image" describe /sample/missing; then
  echo "Unexpected success" >&2
  exit 1
fi
```

If `doctor` fails, check the image ID and writable executable scratch
space first. If only `describe` fails, retry the known example and check
the mount, file size, available memory and permissions. A successful
import establishes local metadata access only.

## Build and transfer a candidate

On a connected Linux x86-64 builder with CPython 3.11, pip, a C compiler
and rootless Podman, work from the source root. For a different version,
follow the [compatibility procedure](../contributing/ghidra-reader.md)
and set `READER_PROFILE` to the path of the reviewed copy in the same shell.
Leave `READER_PROFILE` unset for the repository default. Keep previous inputs and the
previously accepted archive for rollback.

```bash
set -euo pipefail
work=$(mktemp -d)
profile="${READER_PROFILE:-catalog/versions/ghidra-reader.json}"
reader=(python3.11 -m commands.ghidra_reader.profile --profile "$profile")
"${reader[@]}" plan > "$work/plan.json"
cat "$work/plan.json"
base=$(python3.11 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image"])' "$work/plan.json")
podman pull "$base"
base_tag="localhost/spt-base-rocky8:8.10"
podman build --pull=never -f images/base/Dockerfile.rocky8 -t "$base_tag" .
"${reader[@]}" fetch "$work/assets"
```

With those inputs local, continue with networking disabled for build
steps. The [builder](../../commands/ghidra_reader/build.py) copies only
the recipe, selected assets and application files to an isolated context.
The tag fingerprints the recipe and application, including the selected
profile. Record the actual image ID separately. Keep enough space for
the inputs, build layers, temporary copies and archive.

```bash
"${reader[@]}" check "$work/assets"
python3.11 -m commands.ghidra_reader.build --engine podman --profile "$profile" \
  --base-image "$base_tag" "$work/assets" > "$work/reader.json"
python3.11 - "$work/plan.json" "$work/reader.json" <<'PY'
import json, sys
plan, built = (json.load(open(name)) for name in sys.argv[1:])
if plan["profile_sha256"] != built["profile_sha256"]:
    sys.exit("The selected profile changed since the plan. Stop and verify the inputs.")
PY
mkdir -p "$work/delivery/docs/tasks" "$work/delivery/docs/contributing" "$work/delivery/scripts"
mkdir "$work/delivery/search"
mapfile -t search_files < commands/saved_search.files
cp --parents -- "${search_files[@]}" "$work/delivery/search/"
cp scripts/check_runtime_mounts.py "$work/delivery/scripts/"
cp docs/tasks/linux-container-access.md "$work/delivery/docs/tasks/"
cp examples/ghidra-reader/temperature.c "$work/reader.json" "$work/delivery/"
cp docs/tasks/ghidra-{reader,server,local,export,verbose-export}.md "$work/delivery/docs/tasks/"
cp docs/contributing/{ghidra-results,evidence-export}.md "$work/delivery/docs/contributing/"
cd "$work/delivery"
image=$(python3.11 -c 'import json; print(json.load(open("reader.json"))["tag"])')
podman save --format oci-archive -o reader.tar "$image"
sha256sum reader.tar reader.json temperature.c scripts/check_runtime_mounts.py \
  docs/tasks/*.md docs/contributing/*.md "${search_files[@]/#/search/}" > SHA256SUMS
sha256sum SHA256SUMS
```

Transfer the `delivery` directory. Share the digest of `SHA256SUMS`
independently. Links to implementation and test files in the guides
are for contributors with the corresponding source checkout. Keep the
build inputs on the builder for future checks. Run the first section in
a clean Podman store before promoting the candidate. To roll back, verify
and load the retained archive and use its recorded image identity.
