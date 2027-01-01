# frontend-browser

**Bottom line:** runs your Playwright tests in real Chromium and Firefox without
internet, and gives you a report with screenshots. It can install and build the
app too, so one script in one container does it all.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-frontend-browser:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user. |
| **Network** | None to run it. Building the image needs internet |
| **Size** | 2 GB, or 900 MB to transfer. In a pack it shares the layers of `frontend-node-toolchain` |

## Use it for

- Testing a web page or a built web app in Chromium and Firefox
- Taking screenshots of it
- Installing, building and testing an app in one go: this image is [frontend-node-toolchain](frontend-node-toolchain.md) with the browsers added

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load frontend-browser
```

Or build it, which takes a few minutes and needs internet:

```bash
make frontend-browser
```

`docker image ls | grep frontend-browser` shows it when it is there.

## First run

This tests a small page in both browsers. It takes about 10 seconds. Paste it in the repository folder, which is
`~/spt` if you used the [SPT pack](../tasks/testing-pack.md#load-it).

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/frontend-browser
mkdir -p $try
cp -Ru --backup=numbered examples/browser-tests/. $try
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

In the folder of your web project, this installs, builds and tests it in both browsers:

```bash
spt browser-tests
```

[Test a web project in both browsers](../tasks/frontend-images.md) has the same as one plain `docker` command for CI, a page
that runs already, and where everything is in the image.

Your project doesn't need Playwright itself. If it has one, that one runs, and it must have the version of the browsers.

To write the first test, copy the [settings](../../examples/react-app/playwright.config.mjs) and the
[tests](../../examples/react-app/e2e/app.spec.ts) of the sample app: open a page, click, and say what must appear. [Start an app from that sample](../tasks/frontend-develop.md#i-start-a-new-one).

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
| `Executable doesn't exist at /ms-playwright/...` | Your Playwright isn't the version of the browsers. Its advice to run `playwright install` needs internet | Run `playwright test` in place of `npx playwright test`. It says what to install |
| `No tests found` | It is another folder, or the file's name doesn't end with `.browser.cjs` | Go to the project's folder, or rename the file |
| The page stays empty | The test opens an address that needs the internet, or no server is running | Add `webServer`, as above |
| `error while creating mount source path` | Docker can't open your folder | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- It has no WebKit, so it can't test Safari.
- There is no window to watch. Use the screenshots and the trace.
- The local AI features of Firefox don't work.
- The browsers are Playwright's build for Ubuntu 22.04, because there is none for
  Rocky Linux 8. The image build starts both of them as a check.

## More

- [Check a delivered web app](../tasks/frontend-delivery.md#add-or-replace-the-browser) with saved proof
- [Detect a page that shows old data](../tasks/frontend-browser-smoke.md)
- [The recipe](../../images/frontend-browser/README.md), and how to change the browser version
