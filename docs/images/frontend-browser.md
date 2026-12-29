# frontend-browser

**Bottom line:** runs your Playwright tests in real Chromium and Firefox without
internet, and gives you a report with screenshots.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-frontend-browser:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user. Your project brings Playwright itself: [frontend-node-toolchain](frontend-node-toolchain.md) installs it |
| **Network** | None to run it. Building the image needs internet |
| **Size** | 1.9 GB, or 800 MB to transfer |

## Use it for

- Testing a web page or a built web app in Chromium and Firefox
- Taking screenshots of it

To build the app first, take [frontend-node-toolchain](frontend-node-toolchain.md).

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder. The first run needs both images:

```bash
bash spt-pack.sh load frontend-browser frontend-node-toolchain
```

Or build it, which takes a few minutes and needs internet:

```bash
make frontend-node-toolchain frontend-browser
```

`docker image ls | grep frontend-browser` shows it when it is there.

## First run

This installs Playwright with the first image, and tests a small page in both
browsers with the second. It takes about 30 seconds. Paste it in the repository folder, which is
`~/spt` if you used the [SPT pack](../tasks/testing-pack.md#load-it).

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/frontend-browser
mkdir -p $try
cp -Ru --backup=numbered examples/browser-tests/. requirements/frontend/package.json \
    requirements/frontend/package-lock.json $try
docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$try:$try" -w "$try" \
    registry.internal/security-platform/spt-frontend-node-toolchain:latest \
    npm ci --offline --ignore-scripts
docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$try:$try" -w "$try" \
    registry.internal/security-platform/spt-frontend-browser:latest \
    npx playwright test
```

A good run ends like this:

```text
[chromium] › page.browser.cjs:4:1 › shows the release that you pick
[firefox] › page.browser.cjs:4:1 › shows the release that you pick
...
2 passed
```

To see each test with its screenshot, start the report and open
http://127.0.0.1:9323 in your browser. Ctrl-C stops it.

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/frontend-browser
docker run --rm -it --init --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$try:$try" -w "$try" -p 127.0.0.1:9323:9323 \
    registry.internal/security-platform/spt-frontend-browser:latest \
    npx playwright show-report report --host 0.0.0.0
```

## Use it on your own work

Your project needs `@playwright/test` in the same version as the browsers, which
is the one in `requirements/frontend/package-lock.json`. The first run installs
it. Then:

1. Copy [the sample's configuration](../../examples/browser-tests/playwright.config.cjs)
   into your project. It names both browsers and keeps screenshots.
2. Write a test like [the sample's](../../examples/browser-tests/page.browser.cjs):
   open a page, click, and say what must appear. End its name with `.browser.cjs`,
   so that Vitest and Playwright don't pick up each other's tests.
3. Run the second `docker run` of the first run, with `try=` and the
   full path of your project before it.

**To test a built app** and not a single file, let Playwright start its server.
Replace the `use` line of the configuration with these two, and use
`page.goto("/")` in the tests:

```js
  webServer: { command: "npx vite preview --port 4173", url: "http://localhost:4173" },
  use: { screenshot: "on", trace: "retain-on-failure", baseURL: "http://localhost:4173" },
```

## Read the result

| Exit code | Meaning |
|---|---|
| 0 | Every test passed in both browsers |
| 1 | A test failed, or there were no tests |

To see a failure, add `-e WRONG=1` before the image's name in the first run. It
shows what the test expected and what the page had:

```text
Expected: "Release 1.8 is ready"
Received: "Release 1.9 is ready"
...
2 failed
```

`results/` then has a screenshot and a trace for each failed test. The
report shows the trace too: the page before and after every step.

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `Timeout 180000ms exceeded` after three minutes, in Firefox | `-e HOME=/tmp` is missing, so Firefox has no folder to write to | Add it |
| `Executable doesn't exist at /ms-playwright/...` | Your Playwright isn't the version of the browsers. Its advice to run `playwright install` needs internet | Use the version in `requirements/frontend/package-lock.json` |
| `No tests found` | It is another folder, or the file's name doesn't end with `.browser.cjs` | Go to the project's folder, or rename the file |
| `ENOTFOUND` for `registry.npmjs.org/playwright`, after a minute | The packages aren't installed | Run the first `docker run` of the first run |
| The page stays empty | The test opens an address that needs the internet, or no server is running | Add `webServer`, as above |
| `error while creating mount source path` | Docker can't open your folder | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- It has no WebKit, so it can't test Safari.
- There is no window to watch. Use the screenshots and the trace.
- The local AI features of Firefox don't work.
- The browsers are Playwright's build for Ubuntu 22.04, because there is none for
  Rocky Linux 8. The image build starts both of them as a check.

## More

- [Check a delivered web app](../tasks/frontend-build.md#add-or-replace-the-browser) with saved proof
- [Detect a page that shows old data](../tasks/frontend-browser-smoke.md)
- [The recipe](../../images/frontend-browser/README.md), and how to change the browser version
