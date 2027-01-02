# frontend

**Bottom line:** installs, builds and tests a web app without internet, in one container: Node 22, npm with about 790
packages ready to install, Vite, Vitest, Playwright, and real Chromium and Firefox. Your machine needs only Docker.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-frontend:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user |
| **Network** | None to run it. Building the image needs internet |
| **Size** | 2 GB, or 900 MB to transfer. An installed project takes about 500 MB more |

Until 2.2.0 these were two images. **Both old names, `spt-frontend-node-toolchain` and `spt-frontend-browser`,
lead to this one** until SPT 3.

## Use it for

**In your project:** [`spt run web`](../tasks/runs.md).

- Installing, testing and building a web app with React, Vite, TypeScript, Tailwind and Vitest
- Testing it, or any page, in Chromium and Firefox, with a report and screenshots
- Looking at the built app in your own browser

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load frontend
```

Or build it with internet, in a few minutes:

```bash
make frontend
```

`docker image ls | grep spt-frontend` shows it when it is there. A site that needs no browser tests can
[build it without browsers](../../images/frontend/README.md#without-browsers).

## First run

This copies a small React app, installs its packages, runs its two tests, builds it, and tests a page in both browsers, all
without a network, in about 30 seconds. Paste it in the repository folder, which is `~/spt` if you used the
[SPT pack](../tasks/testing-pack.md#load-it).

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/frontend
mkdir -p $try
cp -Ru --backup=numbered examples/frontend-build/. examples/browser-tests/. requirements/frontend/package.json \
    requirements/frontend/package-lock.json $try
docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$try:$try" -w "$try" \
    registry.internal/security-platform/spt-frontend:latest \
    sh -ec 'npm ci --offline --ignore-scripts; npm test; npm run build; npx playwright test'
```

A good run has these lines:

```text
Tests  2 passed (2)
...
✓ built in
...
[chromium] › page.browser.cjs:4:1 › shows the release that you pick
[firefox] › page.browser.cjs:4:1 › shows the release that you pick
...
2 passed
```

To see the built app, start a small server and open http://127.0.0.1:4173 in your browser. Ctrl-C stops it.

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/frontend
docker run --rm -it --init --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$try:$try" -w "$try" -p 127.0.0.1:4173:4173 \
    registry.internal/security-platform/spt-frontend:latest \
    npx vite preview --host 0.0.0.0
```

For each browser test with its screenshot, put `-p 127.0.0.1:9323:9323` and
`npx playwright show-report report --host 0.0.0.0` there, and open http://127.0.0.1:9323.

## Use it on your own work

In the folder of your web app, this installs, tests and builds it, and tests it in both browsers:

```bash
spt run web
```

**[Make, test and change a web app](../tasks/frontend-develop.md)** has the rest: a sample app to copy, a live page while
you work, and the repairs for an app from elsewhere. [Test in both browsers](../tasks/frontend-images.md) has one
plain `docker` command for CI, and where everything is in the image.

**Without internet, your app can use only the packages and versions in the image.**
[Which package to use for what](../tasks/frontend-choose-packages.md) lists them all. For another one,
[update the image](../tasks/frontend-packages.md#updating-the-cache).

## Read the result

The exit code is 0 when all is well, and anything else when a step failed. The steps after it don't run, and `dist/` keeps
the build from before.

A failed unit test shows `×` or `FAIL` with its name. To see a failed browser test, add `-e WRONG=1` before the image's name in
the first run:

```text
Expected: "Release 1.8 is ready"
Received: "Release 1.9 is ready"
...
2 failed
```

`results/` then has a screenshot and a trace for each failed test. The trace shows the page before and after every step.

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `This image does not have NAME` | The package, or that version, isn't in the image, and no npm registry answers | Take one that `spt-frontend-version --packages` lists, or update the image |
| `npm error code ENOTCACHED` | The same, with `npm ci`: your lockfile names it | [Move the app](../tasks/frontend-develop.md#move-an-app-to-newer-packages) to the versions of the image |
| `can only install with an existing package-lock.json` | `npm ci` needs a lockfile | Run `npm install --ignore-scripts` once, which writes one |
| `Log files were not written` | npm wants to write its log into the image | Nothing. The real error is above it |
| `Timeout 180000ms exceeded` after three minutes, in Firefox | `-e HOME=/tmp` is missing, so Firefox has no folder to write to | Add it |
| `Executable doesn't exist at /ms-playwright/...` | Your Playwright isn't the version of the browsers | Run `playwright test` in place of `npx playwright test`. It says what to install |
| `No tests found` | It is another folder, or the settings look for other names | Go to the project's folder, or [name the tests as the settings say](../tasks/frontend-images.md#one-command) |
| `error while creating mount source path` | Docker can't open your folder | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- `--ignore-scripts` skips the install scripts of packages. A package that needs its script may not work.
- It has no `git`, `pnpm`, Python or C compiler, so npm can't compile a native package.
- It has no WebKit, so it can't test Safari.
- The browsers are Playwright's build for Ubuntu 22.04, because there is none for Rocky Linux 8. The image build starts both
  as a check. The local AI features of Firefox don't work.

## More

- [Show a graph, code and notes](../tasks/frontend-evidence-pages.md)
- [How to update the packages](../tasks/frontend-packages.md)
- [Check that a transferred image is the one that was sent](../tasks/frontend-delivery.md)
- [Detect a page that shows old data](../tasks/frontend-browser-smoke.md)
- [The recipe](../../images/frontend/README.md), a build without browsers, and how to change the browser version
