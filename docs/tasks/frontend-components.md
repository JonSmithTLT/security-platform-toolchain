# Build a frontend now and add Chromium later

Use two independent [component deliveries](component-setup.md). The first
installs the Node carrier, offline npm cache, lock, example and receiver
tools. It already includes the Playwright **runner** used by the build.
The second supplies the matching browser image, libraries and fonts. It
needs the installed build component at the pinned version. Keep the compiled
sites and runner outside setup. No rebuild or original delivery is needed to
check them later.

If you opened this guide in the browser add-on, get the installed build
directory from `result.active["frontend-build"].path` in `spt status --json`
with the same `--root`. That directory is `$node_dir` below. Its `scripts/`
folder holds both shared commands. Open `$node_dir/docs/tasks/frontend-components.md`
for working links to the helper and the build walkthrough. The Docker
qualification link at the end points to the full source checkout.

Use Linux x86-64, Bash, Python 3.11, jq and either Docker or rootless Podman
as an ordinary user. Use the same engine on both ends. Work on a private
local filesystem with executable mounts. Use trusted images and unused
tags. Review redistribution terms before sending anything.

## Existing transfers

An installed build keeps its original receiver tools. Reopen it with
those tools. The current build delivery includes a shared image helper
and both components include this revised guide. The version 1 examples
below assume a fresh selection. If you already distributed version 1,
advance the build and browser versions and image tags together. Set
`--build-version` to the new build version and adjust the version check
after installation.
Reusing a version for changed files causes `VERSION_CONFLICT`.

If a browser is already selected, it pins the previous build. For these
separate deliveries, install the matched pair in a fresh `--root` and
keep the previous selection available until the checks pass.

## Send the build

Start in a matching reviewed source checkout on the connected builder.
Choose `engine=docker` for Docker or keep `podman` for rootless Podman.
These commands stage just the reviewed build inputs.

```bash
set -euo pipefail
umask 077
engine=podman
out=$(mktemp -d "$HOME/ui-delivery.XXXXXXXX")
echo "$out"
stage="$out/context"
for file in requirements/frontend/package{,-lock}.json images/frontend-node-toolchain/Dockerfile \
            data-bundles/fetch/fetch-frontend-npm-cache.sh; do
    install -D -m 0600 "$file" "$stage/$file"
done
FRONTEND_ENGINE="$engine" bash "$stage/data-bundles/fetch/fetch-frontend-npm-cache.sh"
"$engine" build --network=none -f "$stage/images/frontend-node-toolchain/Dockerfile" \
    -t localhost/spt-frontend-build:1 "$stage"
pack=(python3.11 -B -E -s scripts/frontend_component.py pack)
"${pack[@]}" frontend-build --engine "$engine" --version 1 \
    --delivery "$out/node" | tee "$out/node.json"
```

Transfer only `node/`. Share `result.launcher_sha256` and `result.sha256`
(the catalog digest) from `node.json` over a separate trusted channel.
Keep the receipt. The [helper](../../scripts/frontend_component.py) saves
one Docker archive and its configuration digest, copies an explicit file list
and calls `spt pack` with 128 MiB parts. Plan for one temporary archive plus
the delivery on the sender. On the receiver allow for the incoming parts,
installed files, build output and the engine's own storage and scratch.
`result.archive_bytes` and `result.payload_bytes` measure different things.

## Send the optional browser when needed

Use the same reviewed source and sender settings. This Linux amd64 runtime
matches the example's Playwright 1.59.1 lock. Chromium revision 1217 is the
only browser checked. The image contains other browsers too.

```bash
runtime=mcr.microsoft.com/playwright@sha256:eac9b0a5312cdab40ee8c2429df5bf19bffdccf8f3bf3c42268e173f97541645
"$engine" pull "$runtime"
"$engine" tag "$("$engine" image inspect --format '{{.Id}}' "$runtime")" localhost/spt-frontend-browser:1
"${pack[@]}" frontend-browser --engine "$engine" --version 1 --build-version 1 \
    --delivery "$out/browser" | tee "$out/browser.json"
```

Transfer just `browser/catalog.json` and `browser/parts/frontend-browser/`
in that layout. Share `result.sha256` independently. Reuse the first verified
launcher. The sender can prepare this add-on without the Node image or its
parts. Increase the component version and matching tag for changed files.
A Playwright runner upgrade can require a new lock, build and compiled proof.

## Choose the receiving store

On a separate offline receiver set `engine=podman` or `engine=docker`.
Use a fresh engine store for qualification. The following optional example
isolates a **test** store on an existing rootless Podman system with
`fuse-overlayfs`. Use a new Bash session for this trial and keep the same
environment through both installs. The wrapper applies to all Podman
commands launched from this session. Keep the paths to reopen this store.

```bash
set -euo pipefail
umask 077
engine=podman
export PODMAN_EXE FUSE trial
PODMAN_EXE=$(type -P podman)
FUSE=$(type -P fuse-overlayfs)
trial=$(mktemp -d "$HOME/ui-store.XXXXXXXX")
mkdir "$trial/bin"
cat > "$trial/bin/podman" <<'SH'
#!/usr/bin/env bash
set -eu
exec "$PODMAN_EXE" --root "$trial/graph" --runroot "$trial/run" \
    --storage-driver overlay --storage-opt "overlay.mount_program=$FUSE" "$@"
SH
chmod 0700 "$trial/bin/podman"
export PATH="$trial/bin:$PATH"
podman info --format '{{.Store.GraphRoot}}'
images=$(podman image ls -aq)
[[ -z $images ]]
```

Confirm the graph root is the new directory. Use the receiver's ordinary
Podman configuration on a fresh VM if it uses another compatible storage
driver. Docker qualification uses a separate empty receiving daemon.

## Install and build offline

Set `node_media` to the absolute path of the received `node/` directory.
Check the two trusted digests before executing the launcher. Run each setup
command in a terminal and review the proposed versions, paths and sizes.
Type `apply` only for the intended plan. The first plan adds
`frontend-build` version 1 alone.

```bash
set -euo pipefail
umask 077
run=$(mktemp -d "$HOME/ui-receiver.XXXXXXXX")
echo "$run"
state="$run/setup"
read -rp 'Trusted launcher SHA-256 > ' launcher_sha
read -rp 'Trusted build catalog SHA-256 > ' node_sha
[[ $launcher_sha =~ ^[0-9a-f]{64}$ && $node_sha =~ ^[0-9a-f]{64}$ ]]
install -m 0600 "$node_media/spt" "$run/spt"
(cd "$run" && printf '%s  spt\n' "$launcher_sha" | sha256sum --check -)
spt=(python3.11 -I "$run/spt")
"${spt[@]}" init "$node_media" --sha256 "$node_sha" --root "$state" --select frontend-build
"${spt[@]}" status --root "$state" --json > "$run/initial.json"
node_dir=$(jq -er '.result.active["frontend-build"].path' "$run/initial.json")
load=(python3.11 -B -E -s "$node_dir/scripts/frontend_component.py" load
      --engine "$engine" --launcher "$run/spt" --root "$state")
"${load[@]}" frontend-build | tee "$run/node-image.json"
node_id=$(jq -er '.result.image_id' "$run/node-image.json")
check=(python3.11 -B -E -s "$node_dir/scripts/qualify_frontend.py" --engine "$engine"
       --output "$run/build")
"${check[@]}" "$node_id" | tee "$run/build-only.json"
jq -e '.status == "ok" and .result.build.tests == 2 and .result.browser.status == "unavailable"' \
    "$run/build-only.json"
```

Setup verifies the files and activates the selection. Only the explicit
`load` command talks to the image engine. It checks the active files,
loads a missing tag and verifies a streamed save of the **local image ID**
against the sender's **configuration digest**. The IDs can differ across
stores. Reserve the tags for this transfer and avoid concurrent tag changes.
An existing tag is checked without replacement. For `IMAGE_LOOKUP_FAILED`,
check engine and storage access before retrying. For `CONFIG_MISMATCH`,
stop and investigate the tag and sender. A component digest,
image identity and working filesystem permissions are separate checks.

Keep `$run` private and persistent. The build records the real caller UID
and GID, tests the offline cache and writes both compiled sites to
`build/proof`. Containers run with pulls and networking disabled. The
receiver checks the caller's ownership of output files. See the
[task walkthrough](frontend-build.md) for manual UI checks. Disconnect
the first medium. Keep the verified launcher and original build output.

## Add the browser

Set `browser_media` to the new directory with the trusted catalog and
browser parts. In a fresh shell restore `run`, `state`, `engine`, the same
engine store and the `spt`, `node_dir`, `load` and `check` definitions above.
Do not rerun the build. Expect only `frontend-browser` to be added.

```bash
read -rp 'Trusted browser catalog SHA-256 > ' browser_sha
update=(update "$browser_media" --sha256 "$browser_sha" --root "$state" --select frontend-browser)
"${spt[@]}" "${update[@]}"
"${spt[@]}" status --root "$state" --json > "$run/added.json"
jq -es '.[0].result.active["frontend-build"] == .[1].result.active["frontend-build"]
    and .[1].result.active["frontend-browser"].version == 1' "$run/initial.json" "$run/added.json"
"${load[@]}" frontend-browser | tee "$run/browser-image.json"
browser_id=$(jq -er '.result.image_id' "$run/browser-image.json")
"${check[@]}" --browser "$browser_id" | tee "$run/verified.json"
jq -es '.[0].result.build == .[1].result.build and .[1].result.browser.status == "ok"
    and (.[1].result.browser.views | length == 3)' "$run/build-only.json" "$run/verified.json"
```

The check reopens the exact retained proof. Expect the first desktop build
and the current desktop and mobile builds, with correct release citations
and rejection of stale, empty and failed responses. A matching version
label alone is insufficient. Check `error.code` on nonzero exit.

## Roll back the selection

After the trial, stop using the browser and preview the rollback. Confirm
only if the proposed selection restores the build alone.

```bash
"${spt[@]}" rollback --root "$state"
"${spt[@]}" status --root "$state" --json > "$run/rollback.json"
jq -es '.[0].result.active == .[1].result.active' "$run/initial.json" "$run/rollback.json"
```

The browser becomes inactive. Its files, any loaded engine image and the
saved build remain on disk. The helper refuses to load an inactive task.
To restore, repeat the reviewed update and browser check with the add-on
media. Never use a damaged delivery. On `WRONG_CATALOG` or `DAMAGED_PART`,
check `status` and request the correct transfer before retrying.

For scripted preview and approval see [component setup](component-setup.md#scripted-use).
The [Docker qualification](../../.github/ci/qualify-frontend.sh) checks
rejected transfers, rollback, browser loss and restoration using only
disposable media and an initially empty receiver.
