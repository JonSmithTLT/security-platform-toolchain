# Frontend Node Toolchain and Dependency Cache

This lane builds a Node 22 frontend dependency/toolchain image for the
operational UI of the downstream web application. It is a transport artifact
for air-gapped frontend development and CI, not a mandate that every downstream
image install every package.

## Scope

The package set is defined in `requirements/frontend/package.json` and follows
the downstream web application's frontend stack:

- React, Vite, TypeScript, React Router
- OpenAPI-generated types and typed fetch
- React Query and Zod
- Tailwind, CVA, Radix primitives, lucide
- command palette, toasts, resizable panes, virtualized lists
- TanStack Table, React Flow, dagre, Recharts
- forms, markdown/JSON/code artifact viewers, CSV/YAML helpers
- Vitest, Testing Library, MSW, ESLint, Prettier
- optional Playwright package dependencies

The first blessed validation path is npm because it maps cleanly to common
Artifactory/internal npm registry setups. `pnpm` is included in the dependency
pack, but the downstream project should choose one primary install path before
its CI is finalized.

## Build

```bash
make frontend-npm-fetch DATA_DIR=data-bundles/sources
make frontend-npm-verify DATA_DIR=data-bundles/sources
make frontend-node-toolchain DATA_DIR=data-bundles/sources
make frontend-npm-smoke
```

These four targets default to Docker. For native rootless Podman on Linux,
run `export FRONTEND_ENGINE=podman` before the commands above. Use the
default `REGISTRY_CACHE=0` with Podman. The fetcher also recognizes a Docker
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
  frontend-npm-manifest.json
  SHA256SUMS
```

### Updating the cache

`make frontend-npm-fetch` uses `npm ci` with lifecycle scripts disabled. It
requires both files in `requirements/frontend/` and mounts copies read-only.
The fetch and build use the Node 22 stage of
`images/frontend-node-toolchain/Dockerfile`: Rocky Linux 8.10 with Rocky's
own `nodejs` and `npm` packages. To take those packages from your site's
repository, set `SITE_REPOS` to the folder with the `.repo` files for the
fetch and for `make frontend-node-toolchain`. A direct build needs
`--build-context site-repos=DIR`. See
[Maintain the images offline](tasks/offline-image-maintenance.md).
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

Read the actual Node version, lockfile SHA-256 and package count from
`frontend-npm-manifest.json`. The count includes optional packages for
other platforms. Measure the generated directory with `du -sh` on the build host.

Compatibility decision:

| Package | Decision |
|---|---|
| `eslint` / `@eslint/js` | Pin to `^9` so `eslint-plugin-jsx-a11y` remains compatible |

## Offline Use

To compile and inspect a real example, follow the [offline React build](tasks/frontend-build.md).
It checks a fresh install, two builds and optional Chromium interactions
using separate transfers for the Node carrier and browser.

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

## Air-Gap Notes

- Validation must use the internal npm registry/cache only.
- Do not allow public npm fallback in CI.
- Commit and enforce the lockfile in the real frontend app.
- Playwright package dependencies are included, but the browsers are in a
  separate [browser image](../images/frontend-browser/README.md).
  Use the [offline release selector](tasks/frontend-browser-smoke.md)
  to verify a staged package and browser pair and detect a stale UI result.
- Raw artifact HTML should never be rendered directly; markdown/code/JSON
  viewers must sanitize or escape untrusted content.

## Transfer

The image can be pushed to Docker Hub or saved as a tar for transfer:

```bash
docker save "$REGISTRY/spt-frontend-node-toolchain:$TAG" \
  -o "spt-frontend-node-toolchain-$TAG.tar"
sha256sum "spt-frontend-node-toolchain-$TAG.tar" \
  > "spt-frontend-node-toolchain-$TAG.tar.sha256"
```

Carry `frontend-npm-manifest.json`, `SHA256SUMS`, and the image digest with the
transfer evidence.
