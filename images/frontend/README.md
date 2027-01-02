# frontend

To use the image, start with [its page](../../docs/images/frontend.md). This is the reference for its recipe.

One image to install, build and test a web app without internet, on Rocky Linux 8.10 (x86-64 only). It has:

- Node 22 and npm, from Rocky's packages
- an npm cache for offline `npm ci` with the lockfile `requirements/frontend/package-lock.json`, or with that of SPT 1.0, in
  `/opt/spt-frontend/npm-cache`. Both lockfiles, the manifest and its `SHA256SUMS` are beside it
- Vite, Vitest and Playwright's runner in `/node_modules`, for a project that has none. If a project has its own
  Playwright, that one runs, and it must be the same version
- Chromium, its headless shell, Firefox and FFmpeg in `/ms-playwright`, in the version of that Playwright, with the
  libraries and fonts they need
- the installed RPMs in `/opt/spt/frontend-rpms.txt`

It runs as root without `--user`, so that an image of your own that starts from it can install more. The guides give
`--user`, and any number works. It has no WebKit, which needs a newer glibc than Rocky 8 has.

## Build

Build on a connected machine, from the repository root:

```bash
make frontend
make frontend-npm-smoke
```

The first build fetches the npm packages. After a change of the lockfile, [fetch them again](../../docs/tasks/frontend-packages.md#updating-the-cache).
The build starts both browsers without a network and as an ordinary user. If one does not start, the build stops. To take the
RPMs from your site's repository, set `SITE_REPOS` to the folder with its `.repo` files. The browsers and two libraries still
come from the internet. For rootless Podman, set `export FRONTEND_ENGINE=podman` before.

The image also gets its two names from before 2.2.1, `spt-frontend-node-toolchain` and `spt-frontend-browser`. The targets
`make frontend-node-toolchain` and `make frontend-browser` build it too. All four stay until SPT 3.

To send it to an offline machine, use the [SPT pack](../../docs/tasks/testing-pack.md), or
[move it by hand](../../docs/tasks/frontend-delivery.md#on-the-connected-builder).

## Without browsers

For a site that needs no browser tests, or that wants a smaller image to scan:

```bash
make frontend BROWSERS=no
```

This build needs internet only for npm's packages. It has no Chromium, no Firefox and none of their libraries, and its list
of RPMs is `/opt/spt/node-rpms.txt`. Releases and
packs always have them, so **this build can't be taken for a release**: its tag and its version end with `-no-browsers`, such
as `spt-frontend:latest-no-browsers`, and it gets none of the other names. A scan that names the image or its label
`org.opencontainers.image.version` says so too. Browser tests there end at once and name the image of the release.

SPT's commands take the image of the release. To let them use this one: `export SPT_FRONTEND_IMAGE=registry.internal/security-platform/spt-frontend:latest-no-browsers`.
`spt run web` then installs, builds and runs the unit tests, and fails at the browser tests.

## Where the browsers come from

Playwright has no build for Rocky Linux 8, so the image uses its Ubuntu 22.04
build. Playwright does not check its downloads, so the recipe compares all
browser files with `BROWSERS_SHA256`.

Firefox needs a newer `libstdc++` than Rocky's. The recipe takes `libstdc++`
and `libgcc` from conda-forge, pinned by SHA-256, and puts them in Firefox's
own folder. Each browser starts through a small script,
`common/frontend/browser.sh`, and its files are in `files/` beside it. For
Firefox the script sets the library path. If somebody mounts or copies the
browsers into another image, it says that the libraries are missing there.
`spt-libs/SOURCES` there names the two packages, because the RPM
list does not. Chromium and Node use Rocky's library.

One optional Firefox library, `libonnxruntime.so`, needs a newer glibc and does
not load. Firefox starts without it. Its local AI features do not work.

## Checking it for known vulnerabilities

Syft and Grype find Firefox and the RPMs, but not this Chromium. They look for
text next to the version number that Chromium 161 no longer has. So their lists,
and the ones in an SPT pack, say nothing about Chromium. Compare its version, which the
build prints, with the [Chrome release notes](https://chromereleases.googleblog.com/).

## Change the version

1. Change Playwright in the npm lock, and run `make frontend-npm-fetch`.
2. Run `make frontend`. It stops and prints the new value of
   `BROWSERS_SHA256`.
3. Check that the new Playwright version is the one you meant, put the value in
   the Dockerfile and build again.
4. The lockfile of SPT 1.0 keeps Playwright 1.66.1, so an app that uses it can then no longer run its browser tests in this
   image. Say so in `MIGRATING-2.0.md`.

To update the two libraries, change their names and SHA-256 values in the
Dockerfile. No report tracks them.
