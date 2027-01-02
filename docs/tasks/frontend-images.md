# Test a web project in both browsers, with the frontend images

**Bottom line:** in the folder of your web project, `spt browser-tests` installs, builds and tests it in Chromium
and Firefox, without internet. Below are the same steps as plain `docker` commands for CI, and where
everything is in the images.

It needs both [frontend-node-toolchain](../images/frontend-node-toolchain.md) and
[frontend-browser](../images/frontend-browser.md).

## One command

```bash
spt browser-tests
```

A good run ends like this:

```text
  ✓ The browser tests passed
    Report       ...
```

It does only what is needed:

1. It installs your packages if `node_modules` is missing. If `node_modules` is not what `package-lock.json` or
   `package.json` names, it asks first. After a no it tests with what is installed, and says so beside the result.
2. It builds the page, with your script `build` or with Vite.
3. It runs your browser tests. If your [settings for Playwright](https://playwright.dev/docs/test-configuration) start no
   page and name none, it serves the built one.

A project needs no settings and no install for this. Without settings, both browsers run the tests in `e2e` or
`tests/e2e`, or else every file that ends with `.spec` or `.browser` before its `.js` or `.ts`.

**For a page that runs already,** type the address that you use in your own browser. It can be on this machine, or in
another container. Nothing is installed for the page or built then:

```bash
spt browser-tests --address http://localhost:3000
```

Options for Playwright go after `--`, such as `spt browser-tests -- --project firefox`. For a program, `--json` prints one
[answer](answers.md): `data.report`, `data.results` and the exit code of each step.

**`ok` means that tests ran, and with the right packages as far as SPT can compare them.** A program can't be asked, and neither
can a script without a terminal, so SPT replaces nothing then. These answers are `partial`, also if no test failed, and the exit
code stays 0. Each gap says why:

| Gap | Meaning |
|---|---|
| `OTHER_PACKAGES` | `node_modules` is not what the lockfile or `package.json` names. `at` has the packages, and the message how to repair it |
| `PACKAGES_NOT_COMPARED` | The lockfile is from npm 6 or older, or from pnpm, yarn or bun. Or npm could not say what is installed. Or SPT can't say of some packages whether they are the right ones. `at` has those, and the message why |
| `NO_TEST_RAN` | Every test was skipped. `data.passed` is false then. If Playwright finds no test at all, the answer is an `error` |
| `TESTS_NOT_COUNTED` | An option after `--`, such as `--config`, took the place of SPT's settings |

**Packages that SPT names because it can't compare them:** one that is asked for by a tag, a file or a Git address, if no lockfile
says which copy is right or npm's own record is gone, as after a copy of the folder. An optional one for this system that is not installed.
And what the `package.json` of a workspace asks for beyond the lockfile.

**What SPT doesn't notice:** without a lockfile, it compares only what your
`package.json` names, and not what those packages need. A setup project of Playwright counts as a test.

## In CI, without SPT's command

Two files must be in the project:

- **`package-lock.json`.** If there is none, run `npm install --ignore-scripts` once with the options of the first command below, and commit the file.
- **Settings for Playwright.** Alone, it starts no page, knows no address and uses one browser. Save this as `playwright.config.mjs`, with
  the folder of your tests in `testDir`:

```js
export default {
  testDir: "e2e",
  use: { baseURL: process.env.BASE_URL ?? "http://127.0.0.1:4173", screenshot: "only-on-failure" },
  webServer: process.env.BASE_URL ? undefined : { command: "vite preview --port 4173 --host 127.0.0.1", url: "http://127.0.0.1:4173" },
  projects: ["chromium", "firefox"].map((name) => ({ name, use: { browserName: name } })),
};
```

Then, in the folder of the project:

```bash
docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:$PWD" -w "$PWD" \
    registry.internal/security-platform/spt-frontend-node-toolchain:latest \
    sh -c 'npm ci --offline --ignore-scripts && vite build' &&
docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:$PWD" -w "$PWD" --shm-size 1g \
    registry.internal/security-platform/spt-frontend-browser:latest \
    playwright test
```

The tests see what the first command built, so run both after each change.

To test a page that runs already with these settings, change the second command: take `-e BASE_URL=http://localhost:3000` and
`--network host`, or `--network NAME` with the network of the page's container and that container's name in the address.

In CI, pin a version of both images. Take the two from the same version of SPT.

## What is where

| What | In the image | Which image |
|---|---|---|
| `vite`, `vitest`, `playwright` | On the `PATH`: `/usr/local/bin` | Both |
| Their packages, for a project without its own | `/node_modules` | Both |
| The browsers | `/ms-playwright`, which `PLAYWRIGHT_BROWSERS_PATH` names | `frontend-browser` |
| The npm cache | `/opt/spt-frontend/npm-cache`, which `npm_config_cache` names | `frontend-node-toolchain` |
| The lockfile and its `package.json` | `/opt/spt-frontend/package/` | `frontend-node-toolchain` |

| What | In your project |
|---|---|
| Your settings | `playwright.config.js`, or `.ts`, `.mjs` and so on, beside `package.json` |
| Your tests | Where `testDir` in your settings says |
| Screenshots and traces | `test-results/`, or `outputDir` in your settings. Playwright empties it before each run |
| The report | `playwright-report/index.html`, or `outputFolder` of the `html` reporter in your settings. `spt browser-tests` writes one and says where, unless you choose a reporter after `--`. Playwright alone writes it only with that reporter |

**What must be writable:** the folder of your project, and `HOME`, for which `/tmp` is enough. The images run as any user.
With `--read-only`, add `--tmpfs /tmp`: everything on this page works then.

**Shared memory:** `--shm-size 1g` is a reserve. In the tests with large pictures neither browser used `/dev/shm`, and they
passed with the 64 MB that Docker gives. `--ipc host` is not needed.

## Which version runs

`spt-frontend-version` in either image prints its versions, for a program. The same image always gives the same text:

```bash
docker run --rm registry.internal/security-platform/spt-frontend-browser:latest spt-frontend-version
```

| Program | Version |
|---|---|
| Node | 22.24.0 |
| npm | 10.9.9 |
| Vite | 8.4.4 |
| Vitest | 5.1.2 |
| Playwright | 1.66.1 |
| Chromium | 161.0.8219.4 |
| Firefox | 162.0.1 |

Two images fit if `data.fits` is the same in both.

**The project's own version goes first.** The tools of the image run only if the project has none. That is so for
`npx playwright test`, an npm script and `playwright test`. Playwright must have the version of the browsers.
`playwright test` and `spt browser-tests` say which copy runs, or stop and name both versions and the repair.
An older Playwright that you start with `npx` says `Executable doesn't exist` instead.

A project with `playwright` alone, and without `@playwright/test`, needs no change: its tests use the runner of the image
with the project's own `playwright`.

## Add a package without internet

In the first image, `npm install NAME` adds a package that the image has, to your `package.json` and lockfile too.
This lists all of them with their versions. `chosen` names those that an app asks for, and the others are there because these need them, so a later image can lack one:

```bash
docker run --rm registry.internal/security-platform/spt-frontend-node-toolchain:latest spt-frontend-version --packages
```

npm says within five seconds if the image doesn't have one. If a registry answers, such as one that `.npmrc` in your
project names, npm asks that one, as it does everywhere.

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `This image does not have NAME` | The package, or that version, isn't in the image, and no registry answers | Take one from the list, or [update the image](frontend-packages.md#updating-the-cache) |
| `ENOTCACHED` | `package.json` or the lockfile names a package that the image doesn't have. npm's message names it | The same |
| `The project has Playwright 1.50.0, and the browsers of this image fit ...` | Playwright and the browsers belong together | Run the command that it names in `frontend-node-toolchain` |
| `Executable doesn't exist at /ms-playwright/...` | The same, started with `npx` | `playwright test` says what to run |
| `SPT: this image has no browsers` | The browser tests run in `frontend-node-toolchain`, which can't start a browser | Run the command that it names. It uses the image `frontend-browser` |
| `SPT: this browser is from the image spt-frontend-browser`, `error while loading shared libraries`, or `Host system is missing dependencies` | The browsers were copied or mounted into another image, without the libraries that they need | Run the tests in the image `frontend-browser` itself |
| `can only install with an existing package-lock.json` | `npm ci` needs that file | Make it [as above](#in-ci-without-spts-command) |
| `node_modules is not what package-lock.json names`, or `package.json` | The file changed after the last install, such as with a `git pull` | Answer yes, or do what the message says |
| The tests pass on an old state of the page | Only `playwright test` ran, which builds nothing | Run the first command too |
| `Cannot navigate to invalid URL` | The test opens `/`, and no settings name an address | Add the [settings](#in-ci-without-spts-command) |
| `No tests found` | No file fits `testDir` and `testMatch` | Name the tests as [above](#one-command), or say in your settings where they are |
| `ERR_CONNECTION_REFUSED` with an address | Nothing answers there. In a container, `localhost` is the container itself | Use `--address`, or `--network host` |
| `EACCES` in `node_modules/.vite-temp` | `--user` is missing now, or was in an earlier run that made `node_modules` | Add `--user "$(id -u):$(id -g)"`. If it is there, [make the files yours](frontend-develop.md#serve-the-finished-app) |
| `npm can't write into /tmp` | The container is read-only | Add `--tmpfs /tmp` |
