# The npm packages of the frontend image, and how to update them

The [frontend image](../images/frontend-node-toolchain.md) carries Node 22 and a
cache of npm packages, so that `npm ci` works without internet. This page says
which packages it has, how to build the cache, and how to change it.

## What is in it

[Which package to use for what](frontend-choose-packages.md) lists every package with its version, its use and an
example. `requirements/frontend/package.json` names them, and `package-lock.json` has the exact versions.

The checks install with npm. `pnpm` is in the cache too, but nothing here tests it.

The cache has two sets of versions: those of `package-lock.json`, and those of `package-lock-1.0.json`, the lockfile of
SPT 1.0, which goes with `package-1.0.json`. The second set lets an app from 1.0 install without a change. It costs about 5 MB, because most
packages are the same. It is never updated. It goes when SPT 3 may break things.

## Build

```bash
make frontend-npm-fetch DATA_DIR=data-bundles/sources
make frontend-npm-verify DATA_DIR=data-bundles/sources
make frontend-node-toolchain DATA_DIR=data-bundles/sources
make frontend-npm-smoke
```

These four targets default to Docker. For native rootless Podman on Linux,
run `export FRONTEND_ENGINE=podman` before the commands above. Use the
default `REGISTRY_CACHE=0` with Podman. The variable is only for the frontend
targets and `make frontend-browser`. Every other image is built with Docker, and
`make build-all` refuses another engine. The fetcher also recognizes a Docker
compatibility command that reports `Podman Engine` in `docker version`.
It uses `--userns=keep-id` for Podman and runs the fetch with the caller's
UID and GID. SELinux relabeling is limited to disposable copies of the
input files, generated cache files and smoke output.

Generated data lands under:

```text
data-bundles/sources/frontend-npm/node22/
  npm-cache/
  package/package.json
  package/package-lock.json
  package/package-1.0.json
  package/package-lock-1.0.json
  frontend-npm-manifest.json
  SHA256SUMS
```

### Updating the cache

`make frontend-npm-fetch` uses `npm ci` with lifecycle scripts disabled. It
requires the four files in `requirements/frontend/` and mounts copies read-only.
The fetch and both frontend images use the image `spt-node`, which Make builds from
[`Dockerfile.node`](../../images/tools-base/Dockerfile.node): Rocky Linux 8.10 with Rocky's
own `nodejs` and `npm` packages. To take those packages from your site's
repository, set `SITE_REPOS` to the folder with the `.repo` files for the
fetch and for `make frontend-node-toolchain`. See
[Maintain the images offline](offline-image-maintenance.md).
It stages a fresh cache and replaces the generated `node22/` directory only
after the fetch succeeds. Keep personal files outside that directory.

A first build can fetch a missing directory. A stale or incomplete cache
requires an explicit refresh. After a lockfile change, rerun the four
commands above in order. Refresh older caches once to regenerate checksums
without npm logs. The fetcher uses GNU coreutils, findutils and `flock`
from util-linux. A second fetch against the same cache stops immediately.

On failure, inspect `artifacts/frontend-npm-fetch/frontend-npm-fetch.log`
locally. The last 40 lines also appear on stderr outside GitHub Actions.
The next fetch can remove marked, abandoned staging directories after 24
hours. It leaves unmarked directories and any `.fetch.*/previous` backup
alone. If a fetch was interrupted and `node22/` is missing, inspect the
reported backup before deciding whether to restore it. A cleanup warning
after publication means the new cache is in place. Check the reported
directory for files owned by a previous build user.

For an intentional update on a connected Node 22 host, work in
`requirements/frontend/`. For example, to refresh PostCSS within the current
manifest constraints, run `npm update postcss --package-lock-only --ignore-scripts --no-audit --no-fund`.
Review the entire diff, including transitive and major version changes.
A wildcard permits a major update. Return to the repository root and run the
build and offline checks before submitting the lockfile.

Then run `python3.12 scripts/package_guides.py --write`. It writes the new versions into the
[package guide](frontend-choose-packages.md) and names each package that has no line there yet. A new package also goes into one group of `x-spt-package-groups` in
`package.json`.

Read the actual Node version, lockfile SHA-256 and package count from
`frontend-npm-manifest.json`. It describes the current lockfile only. The count includes optional packages for
other platforms. Measure the generated directory with `du -sh` on the build host.

`eslint` and `@eslint/js` stay at version 9, because `eslint-plugin-jsx-a11y` needs it.
`typescript` stays at version 5, because `openapi-typescript` needs it and `typescript-eslint` does not run with 7.

## Use it without internet

[The image page](../images/frontend-node-toolchain.md) has a first run and the
command for your own project. Keep your project's manifest and lockfile
together. If the lockfile needs a package that is not in the cache, the
install fails: add the package here first.

`make frontend-npm-smoke` installs everything that is in the image's cache, and
loads the main packages.

To move the image, [make an SPT pack](testing-pack.md#make-a-pack).
