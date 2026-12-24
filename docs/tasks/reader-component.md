# Transfer and check the headless Ghidra reader

Choose `ghidra-reader` to browse a shared repository, read a saved
program or export its function listing without a desktop. First prove
a local import with networking disabled. Server access is a separate
check. This component contains one reader image, its release profile
and receipt, receiver tools, a small C example, guides and listing
search sources. It needs no other installed component.

Use Linux x86-64, Bash, Python 3.12, jq and the same engine on each
side. Run as your ordinary user with a local Docker daemon or rootless
Podman supporting `keep-id:uid=1001,gid=1001`. The example needs `cc`.
Use private directories on persistent local storage. Reserve space for
the parts, assembled archive, engine storage and scratch. Keep previously
accepted images and deliveries for recovery. Work with trusted senders
and reviewed releases. Check redistribution terms before transfer.

## Install on the receiving host

If you already selected this component in `START-HERE.md`, retain a
verified copy of `spt`, set `launcher` to its absolute path, `state`
to your installation root (default `$HOME/.spt`), `tools` to a separate
private work directory and `engine` to `podman` or `docker`. Continue
at [Load the active image](#load-the-active-image).

For a first installation, start in the transferred directory. Get both
digests independently. Keep the printed work directory for later.
Choose `engine=docker` below for Docker. In the terminal review the
destination and proposed change to `ghidra-reader`, then type `apply`
only for the expected version. To add the reader to an existing
selection, use its launcher and root with [update](#update-or-recover).

```bash
set -euo pipefail
umask 077
engine=podman
tools=$(mktemp -d "$HOME/reader-tools.XXXXXXXX")
echo "$tools"
launcher="$tools/spt"
state="$tools/components"
read -rp 'Trusted launcher SHA-256 > ' launcher_sha
read -rp 'Trusted catalog SHA-256 > ' catalog_sha
[[ $launcher_sha =~ ^[0-9a-f]{64}$ && $catalog_sha =~ ^[0-9a-f]{64}$ ]]
install -m 0600 spt "$launcher"
printf '%s  %s\n' "$launcher_sha" "$launcher" "$catalog_sha" "$PWD/catalog.json" | sha256sum --check -
python3.12 -I "$launcher" init "$PWD" --root "$state" --select ghidra-reader --sha256 "$catalog_sha"
```

## Load the active image

Use this block after each selection change and to reopen without the
transfer media. Keep the engine store and active files stable while you
work. Use `-B` for installed helpers to avoid writing bytecode into
verified files. Check `status` before using any installed code.

```bash
set -euo pipefail
umask 077
python3.12 -I "$launcher" status --root "$state" --json > "$tools/selection.json"
reader_dir=$(jq -er '.result.active["ghidra-reader"].path' "$tools/selection.json")
python3.12 -B -E -s "$reader_dir/scripts/reader_component.py" load \
  --engine "$engine" --launcher "$launcher" --root "$state" | tee "$tools/loaded.json"
image=$(jq -er 'select(.status == "ok") | .result.image_id' "$tools/loaded.json")
```

Only `load` talks to the engine. It rechecks installed files, loads a
missing tag, streams the local image back for verification and runs
`doctor` by immutable ID with pulls and networking disabled. A second
successful load reports `loaded: false`. The reader checks the JDK,
Ghidra, Python, MCP bridge and pinned packages. Each identity answers
a different question.

| Field | What it identifies |
| --- | --- |
| `revision` and `component_sha256` | Local selection and installed component metadata including file hashes. |
| `profile_sha256` and `build_sha256` | Selected release and complete build input fingerprint. The image tag uses its first 24 hex digits. |
| `config_id` | Image configuration including the ordered layer digests. The receiver compares this with the sender. |
| `image_id` | Local engine ID to run. It can differ from the sender's `reader.json` ID. |
| `doctor.uid` and `doctor.gid` | Process identity inside the container. Podman maps the caller to 1001. Docker uses the caller's numeric IDs. Check host ownership separately. |

## Prove a local import

Run the [access probe](linux-container-access.md) on the receiving
filesystem. It writes, reopens and removes a private test file across
containers. Use a dedicated directory for `:Z` relabeling.

```bash
mode=host
identity=(--user "$(id -u):$(id -g)")
if [[ $engine == podman ]]; then
  mode=mapped
  identity=(--userns=keep-id:uid=1001,gid=1001)
fi
python3.12 -B -E -s "$reader_dir/scripts/check_runtime_mounts.py" \
  --engine "$engine" --mode "$mode" --parent "$tools" "$image"
base_run=("$engine" run --rm --pull=never --read-only "${identity[@]}"
  --cap-drop=ALL --security-opt=no-new-privileges)
local_run=("${base_run[@]}" --network=none --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m)
sample=$(mktemp -d "$tools/input.XXXXXXXX")
cc -O0 -g -o "$sample/temperature" "$reader_dir/temperature.c"
"${local_run[@]}" -v "$sample:/sample:ro,Z" "$image" describe /sample/temperature \
  | tee "$tools/import.json"
jq -e --arg sha "$(sha256sum "$sample/temperature" | cut -d' ' -f1)" \
  '.status == "ok" and .result.name == "temperature" and .result.processor == "x86"
   and .result.analysis == "disabled" and .result.sha256 == $sha' "$tools/import.json"
```

Expect `true`. Ghidra imported the exact bytes and discarded the project
without running the program or analyzing it. For input limits see
[the local example](ghidra-reader.md#start-with-a-transferred-image).
Skip that guide's standalone OCI archive installation for this delivery.

## Read a saved program

Follow [Configure a source](ghidra-server.md#configure-a-source) for the
separate private `server.json`, `password` and `ca.crt` files. Keep them,
jobs, exports and indexes outside both installation and delivery. Set
`READER_SETTINGS` to that dedicated absolute directory. Limit network
access to the approved service. Use this launch array for either engine
in place of that guide's Podman example.

```bash
settings="${READER_SETTINGS:?Set READER_SETTINGS to the private settings directory}"
[[ $settings == /* && -d $settings ]]
reader=("${base_run[@]}" --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g
  -v "$settings:/run/spt:ro,Z")
"${reader[@]}" "$image" repositories
cd "$reader_dir"
```

An agent that [researches large programs](ghidra-research.md#what-the-server-needs)
needs more memory.

Continue with [browse and read](ghidra-server.md#find-and-check-the-exact-file).
Verify one known annotation at its exact saved revision. From the same
shell you can [compare two programs](ghidra-data.md) or
[export and search a listing](ghidra-export.md). Use `$reader_dir` as the
delivery directory in the search steps. Its `search/` includes the listing
client and matching source files. Keep both launch arrays in this shell.
`reader` connects to the server. `local_run` verifies and searches the
export with networking disabled and no access to the settings mount.

For a fresh import on a separate application machine, get the
**Capture and approve the input** block from the matching client's
`docs/tasks/program-import.md` before transferring data. Use it in this
reader shell with `image`, `local_run` and `reader` still set. Keep the
`reading` directory immutable. Retain `doctor.json`, `page.json` and
`export.json` as independent controls after checking the source, first
function, listing total and digests. The client builds its own keyword
index. Never copy the private server settings to the client.

For the scheduled demo with an existing keyword index, retain the
verified export, its manifest digest, the wrapped `$jobs/import.json`
and the index at `$store`. This receipt alone cannot replace the three
controls above. Use a new shell for client setup and separate state.
Keep the approved source selection and reader identity with each job.

## Update or recover

With a trusted new catalog digest and absolute directory `media`,
review the change in a terminal. The sender can transfer just
`catalog.json` and `parts/ghidra-reader/` in their original layout
when reusing the installed launcher. This replaces the selected reader
as one unit, including its image. Other components stay selected.

```bash
python3.12 -I "$launcher" update "$media" --root "$state" \
  --sha256 "$catalog_sha" --select ghidra-reader
```

Repeat [Load the active image](#load-the-active-image) and the local proof.
A failed load leaves the file selection in place. To undo the most recent
selection change, review `python3.12 -I "$launcher" rollback --root "$state"`
and type `apply` only for the intended previous selection. Recheck `status`
and reload if it contains the reader. Rollback changes selected files
only. Engine tags, site settings and data have their own lifecycles.

| Symptom | Next step |
| --- | --- |
| Wrong catalog or damaged part | Verify the independent digest and replace the bad transfer from trusted media. Retry the preview. |
| `DAMAGED_STATE` | Stop using installed helpers. Use the verified launcher to restore an intact previous selection or install trusted media in a fresh root. |
| `IMAGE_LOOKUP_FAILED` or `CHECK_ENGINE_AND_PATHS` | Check the local engine, account, storage and paths. Use the same store on each visit. |
| `CONFIG_MISMATCH` or `CHECK_LOADED_TAG` | Stop. Verify the sender and tag. Retry in a fresh engine store or return to the accepted selection. Existing tags are never intentionally replaced. |
| `DOCTOR_FAILED` or `READER_MISMATCH` | Check the profile and build, UID mapping and executable scratch space. Keep the previous reader until the checks pass. |

## Prepare a delivery on the sender

Use a reviewed source checkout on a connected builder with CPython 3.11 and pip. Keep the
matching profile, build inputs and original build receipt. To change
versions first follow the repository's compatibility procedure in
`docs/contributing/ghidra-reader.md` and set `READER_PROFILE`. The
sender checks the reviewed profile and lock, verifies that the local
tag still names the built image and runs the offline doctor before
packing. Use a new component version when any transferred file changes.

```bash
set -euo pipefail
umask 077
engine=podman
work=$(mktemp -d "$HOME/reader-delivery.XXXXXXXX")
echo "$work"
profile="${READER_PROFILE:-catalog/versions/ghidra-reader.json}"
resolver=(python3.11 -B -m commands.ghidra_reader.profile --profile "$profile")
"${resolver[@]}" plan > "$work/plan.json"
"$engine" pull "$(jq -er .image "$work/plan.json")"
base_tag="localhost/spt-base-rocky8:8.10"
"$engine" build --pull=false -f images/ghidra-reader/Dockerfile.base -t "$base_tag" .
"${resolver[@]}" fetch "$work/assets"
"${resolver[@]}" check "$work/assets"
python3.11 -B -m commands.ghidra_reader.build --engine "$engine" --profile "$profile" \
  --base-image "$base_tag" "$work/assets" > "$work/reader.json"
python3.11 -B -E -s scripts/reader_component.py pack --engine "$engine" --version 1 \
  --profile "$profile" --build-receipt "$work/reader.json" \
  --delivery "$work/delivery" | tee "$work/receipt.json"
```

Transfer only `delivery/`. Send `result.launcher_sha256` and `result.sha256`
from `receipt.json` over an independent trusted channel. Packing stages
one temporary Docker archive and [component parts](component-setup.md)
of at most 128 MiB each. A rebuild of identical inputs can produce
a different config under the same tag. Keep the accepted archive or
qualify that rebuild in a separate engine store.
