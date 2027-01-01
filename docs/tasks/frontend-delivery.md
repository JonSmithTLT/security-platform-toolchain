# Check that a transferred frontend image is the one that was sent

**Your own app is not the matter here.** To build and test it, see [make, test and change a web app](frontend-develop.md).

A developer can check the [frontend image](../images/frontend.md)
by compiling a [React and Vite example](../../examples/frontend-build/) with it.
The browser check then opens the compiled files after the build
container is gone. The two products share a version number. A stale answer
can look plausible until you compare the build and the source revision.

Use Linux x86-64, Bash, Python 3.12 and Docker or rootless Podman as a
non-root user. Use the same engine for a given transfer. These commands
assume trusted, independently verified inputs and a private output
filesystem supporting executable files. The fixture uses SPT's committed
npm manifest and lock as its own. It exercises Vitest, React, plain CSS,
Vite and Playwright. Qualify application-specific dependencies
and scripts separately.

The build stamp hashes the exact inputs. The repository pins LF for this
example so a Git archive made on Windows and a Linux checkout agree.

## On the connected builder

In a fresh reviewed source checkout, choose a new delivery directory and
an unused tag. Use `engine=podman` for native Podman.

```bash
set -euo pipefail
engine=docker
delivery=$(mktemp -d)
echo "$delivery"
make frontend-npm-fetch FRONTEND_ENGINE="$engine"
make frontend FRONTEND_ENGINE="$engine" REGISTRY=localhost TAG=example-1
"$engine" image save -o "$delivery/frontend.tar" localhost/spt-frontend:example-1
python3.12 scripts/image_config_id.py < "$delivery/frontend.tar" > "$delivery/frontend.id"
git archive -o "$delivery/receiver.tar" HEAD -- tests/containers/qualify_frontend.py \
    scripts/check_runtime_mounts.py scripts/image_config_id.py examples/frontend-build requirements/frontend \
    images/frontend images/tools-base docs/tasks/frontend-packages.md \
    docs/tasks/{frontend-delivery,frontend-browser-smoke,linux-container-access}.md
(cd "$delivery" && sha256sum frontend.tar frontend.id receiver.tar > frontend.sha256)
```

The build starts both browsers. The check on the receiver uses Chromium.

Deliver the files, corresponding config digests and independently trusted checksums.
Retain the previous verified set for rollback.

An archive checksum verifies the transfer. The `.id` file contains the
digest of the exact image configuration, including the ordered filesystem
layer digests. Docker's classic and containerd stores can report different
local IDs. The [identity reader](../../scripts/image_config_id.py) compares
content across stores using a streamed save of the loaded image. Use a
trusted, uncompressed Linux amd64 Docker archive. This check does
not establish trust in the sender.

## On the offline receiver

Start in the directory containing the transferred files. Use the builder's
engine and tag. This example expects a fresh local store or an unused tag.

```bash
set -euo pipefail
engine=docker
image=localhost/spt-frontend:example-1
sha256sum --check frontend.sha256
mkdir -m 700 receiver
tar -xf receiver.tar -C receiver
"$engine" image load -i frontend.tar
id=$("$engine" image inspect --format '{{.Id}}' "$image")
"$engine" image save "$id" | python3.12 receiver/scripts/image_config_id.py | cmp - frontend.id
python3.12 receiver/tests/containers/qualify_frontend.py --engine "$engine" --output build "$id" > install.json
cat install.json
```

Expect exit 0, `status: ok`, `data.build.tests: 2` and
`data.browser.status: unavailable`. The [receiver](../../tests/containers/qualify_frontend.py)
runs containers with `--pull=never --network=none`, a read-only root
filesystem and your numeric identity. Podman also uses `--userns=keep-id`.
It checks the npm files in the image, runs `npm ci --offline --ignore-scripts`
against a writable cache copy and builds two versions in fresh directories.
A second installation with the cached React tarball removed must report
`ENOTCACHED`. Only a disposable copy is changed.

The example treats any nonempty project-level npm install or prepare hook
(including `prepublish`) as unreviewed and stops before installation.
Dependency hooks stay disabled. A lockfile's `hasInstallScript` flag says
only that a hook exists. The example cannot tell whether a dependency
needs that hook for features outside the tested workflow. Review those
requirements separately before using a different package set.

`build/build.json` records Node, npm, platform, input hashes, the base
digest specified by the recipe, actual image ID, elapsed times, compiled
asset hashes and a digest of both sites and the runner. `proof_bytes` counts
their file bytes. Engine-reported image sizes can include shared layers.
For a manual look, serve just the current build on loopback.

```bash
python3.12 -m http.server 8000 --bind 127.0.0.1 --directory build/proof/current
```

Open [the local inspector](http://127.0.0.1:8000), choose each product,
press **Show details** and check the table below. Stop the preview with
Ctrl+C.

## Open it in the browser

Keep `build` intact and private. The browser runs the transferred code
and the packages installed in the build step. A local checksum catches
accidental changes. Only reopen output you trust.

```bash
python3.12 receiver/tests/containers/qualify_frontend.py --engine "$engine" --output build \
    --browser "$id" > interaction.json
cat interaction.json
```

Run this in the same terminal. The runner verifies the saved hashes,
serves only compiled files over loopback and checks the installed
Playwright version, Chromium revision, actual browser version and computed
CSS. It records the executable digest. `data.browser.status` must be `ok`. Its three
`views` show the first UI build at 1280 pixels and the new build at
1280 and 375 pixels. Both keyboard and pointer selection must return the
following values in order.

| Release | Visible result | Citation |
|---|---|---|
| Compass | Compass 1.8 / build 41 | compass/1.8/notes.md · revision 6 |
| Gauge | Gauge 1.8 / build 73 | gauge/1.8/notes.md · revision 9 |

The runner holds each request open, tries a second keyboard submission
and checks that the previous selection has cleared. It waits for the
browser to finish that exact request and verifies HTTP 200 before reading
the result. The three Gauge controls return stale Compass data (200), an
empty body (200) and valid Gauge data with HTTP 503. Each must produce
an error with no old details visible. A skipped view or missing control
fails the check.

After reloading the same archive, compare the saved build, image ID on the same receiver, executable hash, versions, controls and all
views. Report elapsed time and the engine's local size separately. Use the
archive byte count when planning a transfer.

## Recover a failed check

A failed job exits 1 with `status: error`, `data: null` and an error
with its code and `stage`. The line has the [form of every SPT answer](answers.md). Inspect the redirected JSON file even if the command
stopped the shell script.

| Code or symptom | Next step |
|---|---|
| Configuration mismatch from `cmp` | Stop before running the image. Check the tag, platform and independently verified sender files. Restore the previous verified set if needed. |
| `IMAGE_NOT_LOADED` or `CHECK_IMAGE_AND_MOUNTS` | Check the local ID, tag and [private mounts](linux-container-access.md) with the same engine. |
| `DAMAGED_CARRIER` or `CARRIER_MISMATCH` | Check the checksums of the transferred image, Node version and both original input hashes. |
| `MISSING_CACHED_PACKAGE` | The initial offline install reported `ENOTCACHED`. Recreate the matching [cache](frontend-packages.md#updating-the-cache) and image on the connected side, then retry with a new output directory. |
| `UNREVIEWED_INSTALL_HOOK` | Review the project’s install and prepare scripts separately. Keep scripts disabled for this example. |
| `INSTALL_FAILED` | Check npm compatibility, lock consistency, storage and work directory permissions. |
| `TESTS_FAILED`, `TESTS_SKIPPED`, `CACHE_CONTROL_FAILED` or `BUILD_FAILED` | Verify the lock, scripts and writable work filesystem. Preserve the previous result. |
| `CHANGED_PROOF` | Restore the intact, trusted build directory or run a new build. |
| `MISSING_BROWSER`, `BROWSER_MISMATCH` or `BROWSER_CHECK_FAILED` | The image must be [one with browsers](../../images/frontend/README.md#without-browsers), of the Playwright version in the lock. Retry with the previous verified image and the same build. |
| `INCOMPLETE_LOOKUP` or `WRONG_LOOKUP_STATUS` | Check the compiled JSON files and whether the browser finished the expected request with the correct status. |
| `WRONG_BUILD`, `WRONG_CONTENT` or `STALE_SELECTION` | Inspect the UI build stamp, release identities and citations in the manual preview. |

For a new Playwright version, stage and verify its matching lock, image
and outputs together under new names. Keep the old set until the
new result passes. For your own project run its checks in a clean copy
with its original manifest and lock. Use the [static browser check](frontend-browser-smoke.md)
if you only want to test a staged browser against a local HTML fixture.
