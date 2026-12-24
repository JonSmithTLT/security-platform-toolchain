# frontend-node-toolchain

To use the image, start with [its page](../../docs/images/frontend-node-toolchain.md).
This is the reference for its recipe.

Node 22 frontend toolchain and npm dependency-cache artifact for the operational
UI of the downstream web application.

This image is intended for connected-side build/promotion and air-gap transfer.
It carries:

- Node 22 and npm, from Rocky Linux 8.10
- the installed RPMs in `/opt/spt/frontend-node-rpms.txt`
- `requirements/frontend/package.json`
- the reviewed `requirements/frontend/package-lock.json`
- npm cache contents for offline `npm ci`
- `frontend-npm-manifest.json`
- `SHA256SUMS`

## Build

```bash
make frontend-npm-fetch
make frontend-npm-verify
make frontend-node-toolchain
make frontend-npm-smoke
```

For rootless Podman, set `export FRONTEND_ENGINE=podman` before running
the four targets. Run the fetch again after changing either input or the
Dockerfile. See the [cache refresh guide](../../docs/frontend-node-toolchain.md#updating-the-cache).

## Offline Install Pattern

Use the [transferred frontend example](../../docs/tasks/frontend-build.md)
for an offline build with an optional Playwright check on the compiled UI.

Run the example in a disposable container with networking disabled. It installs
the package set shipped in the image and leaves the host project untouched.

```bash
docker run --rm --network none \
  "$REGISTRY/spt-frontend-node-toolchain:$TAG" \
  sh -ec '
    cd /opt/spt-frontend
    sha256sum --check --quiet SHA256SUMS
    cp package/package.json package/package-lock.json /workspace/
    cd /workspace
    npm ci --offline --ignore-scripts
    node -p "require(\"react\").version"
  '
```

For your own project, keep its manifest and lockfile together. Run
`npm ci --offline --ignore-scripts` in a disposable copy of that project.
If its lock needs a tarball outside this cache, the offline install will fail.
Resolve the difference on the connected side before transfer.

## Notes

- npm is the first blessed validation path because it maps cleanly to common
  internal npm/Artifactory setups.
- `pnpm` is included in the dependency pack for future use, but the project
  should bless one install path before its CI is finalized.
- Playwright package dependencies are included, but the browsers are in the
  separate [browser image](../frontend-browser/README.md).
