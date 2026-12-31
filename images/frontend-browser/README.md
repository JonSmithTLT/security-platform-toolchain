# frontend-browser

To use the image, start with [its page](../../docs/images/frontend-browser.md). This is
the reference for its recipe.

Chromium and Firefox for Playwright on Rocky Linux 8.10 (x86-64 only), for checks of a
built UI without internet. The browsers match the Playwright version in
`requirements/frontend/package-lock.json`.

The image has:

- Chromium, its headless shell, Firefox and FFmpeg in `/ms-playwright`
- the libraries and fonts they need, and Node 22, from Rocky's packages
- the installed RPMs in `/opt/spt/frontend-browser-rpms.txt`
- the user `spt` (1001:1001). Another numeric `--user` works too.

It does not have the Playwright package. Your project brings that, in the
same version. It has no WebKit, which needs a newer glibc than Rocky 8 has.

## Build

Build on a connected machine, from the repository root:

```bash
make frontend-browser
```

The build starts both browsers without a network and as an ordinary user. If
one does not start, the build stops. To take the RPMs from your site's
repository, set `SITE_REPOS` to the folder with its `.repo` files. The npm
packages, the browsers and two libraries still come from the internet.

To send it to an offline machine, use the [SPT pack](../../docs/tasks/testing-pack.md),
or [move the build image and this one by hand](../../docs/tasks/frontend-build.md#on-the-connected-builder).

## Use

Mount a folder that holds your test and its `node_modules`:

```bash
docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD:/workspace:ro,Z" registry.internal/security-platform/spt-frontend-browser:latest node check-ui.js
```

If a test runner writes reports, mount a writable folder for them.

## Where the browsers come from

Playwright has no build for Rocky Linux 8, so the image uses its Ubuntu 22.04
build. Playwright does not check its downloads, so the recipe compares all
browser files with `BROWSERS_SHA256`.

Firefox needs a newer `libstdc++` than Rocky's. The recipe takes `libstdc++`
and `libgcc` from conda-forge, pinned by SHA-256, and puts them in Firefox's
own folder. A small `firefox` script there sets the library path and starts
`firefox-bin`. `spt-libs/SOURCES` there names the two packages, because the RPM
list does not. Chromium and Node use Rocky's library.

One optional Firefox library, `libonnxruntime.so`, needs a newer glibc and does
not load. Firefox starts without it. Its local AI features do not work.

## Checking it for known vulnerabilities

Syft and Grype find Firefox and the RPMs, but not this Chromium. They look for
text next to the version number that Chromium 161 no longer has. So their lists,
and the ones in an SPT pack, say nothing about Chromium. Compare its version, which the
build prints, with the [Chrome release notes](https://chromereleases.googleblog.com/).

## Change the version

1. Change Playwright in the npm lock.
2. Run `make frontend-browser`. It stops and prints the new value of
   `BROWSERS_SHA256`.
3. Check that the new Playwright version is the one you meant, put the value in
   the Dockerfile and build again.
4. The lockfile of SPT 1.0 keeps Playwright 1.66.1, so an app that uses it can then no longer run its browser tests in this
   image. Say so in `MIGRATING-2.0.md`.

To update the two libraries, change their names and SHA-256 values in the
Dockerfile. No report tracks them.
