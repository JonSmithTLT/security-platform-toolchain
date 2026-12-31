# frontend-node-toolchain

To use the image, start with [its page](../../docs/images/frontend-node-toolchain.md).
This is the reference for its recipe.

Node 22 and a cache of npm packages, to build a web app without internet. It has:

- Node 22 and npm, from Rocky Linux 8.10
- Vite, Vitest and Playwright's runner in `/node_modules`, for a project that has none. Browsers are only in `frontend-browser`
- the installed RPMs in `/opt/spt/frontend-node-rpms.txt`
- `requirements/frontend/package.json`
- the reviewed `requirements/frontend/package-lock.json`
- `requirements/frontend/package-1.0.json` and `package-lock-1.0.json`, the same two files of SPT 1.0
- npm cache contents for offline `npm ci` with either lockfile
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
Dockerfile. See the [cache refresh guide](../../docs/tasks/frontend-packages.md#updating-the-cache).

[Which packages it has, and what each is for](../../docs/tasks/frontend-choose-packages.md).
[How to change them](../../docs/tasks/frontend-packages.md).
