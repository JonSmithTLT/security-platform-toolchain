# Make, test and change a web app

**Bottom line:** your machine needs no Node, npm or browser. In the folder of your app, `spt run web` installs its
packages, runs its unit tests, builds it and tests it in Chromium and Firefox, in one SPT image and without internet.

| You have | Do this |
|---|---|
| An app | [Check it](#i-have-an-app) |
| Only an idea | [Copy the sample app](#i-start-a-new-one), which passes this check from the start |
| A machine with Docker and the image, but without `spt`, such as a CI runner | [Use the plain `docker` command](frontend-images.md#in-ci-without-spts-command) |

You need the image [`frontend`](../images/frontend.md), and `spt` [set up](menu.md).

## I have an app

In its folder:

```bash
spt run web
```

A good run ends like this, and takes about half a minute:

```text
  ✓ web 1        finished  2027-01-01 16:41  unit tests: 2 passed, browser tests: 6 passed
```

If it stops, the lines above its last one say why. For an app that was made with other versions, see
[the usual places](#bring-an-app-from-elsewhere). No tests yet? [Where they go](frontend-images.md#one-command).

**A script of your own that checks the app** needs only that line: its exit code is 0 if all passed. Call no `npm` there,
because that runs on your machine and not in the image.

## I start a new one

Copy the [sample app](../../examples/react-app/), in the repository folder. It is `~/spt` if you used the
[SPT pack](testing-pack.md#load-it).

```bash
mkdir ~/my-app && cp -R examples/react-app/. ~/my-app
cd ~/my-app
spt run web
```

| In it | What to do with it |
|---|---|
| `src/`, `index.html` | The sample: a form with a date picker, a table, a chart and a graph. Put your own pages there |
| `src/app.test.tsx` | Unit tests. Name yours `*.test.ts` or `*.test.tsx` |
| `e2e/app.spec.ts` | Browser tests, which answer for the API. Name yours `*.spec.ts` |
| `package.json` | Your packages. The first run writes `package-lock.json`: commit it too |
| The other files | Settings for Vite with Tailwind, TypeScript, Playwright and ESLint. They can stay as they are |

[Which package to use for what](frontend-choose-packages.md) lists what you can add.

## Every day

| Step | Command |
|---|---|
| A live page that shows each change that you save | `spt run web --live` |
| Add a package | Name it in `package.json`, such as `"zod": "*"`. The next `spt run web` installs it |
| Everything, before you commit | `spt run web` |

For a single step, paste this in the folder of your app. It runs a command in the image:

```bash
app=$PWD
image=registry.internal/security-platform/spt-frontend:latest
web() {
    docker run --rm -i$([ -t 0 ] && echo t) --init --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$app:$app" -w "$app" "$@"
}
```

| Step | Command |
|---|---|
| Remove a package, or add one without a run | `web --network none $image npm uninstall NAME`, or `install` in place of `uninstall` |
| Install again after a change of the lockfile | `web $image npm ci --offline --ignore-scripts` |
| Unit tests that run again on each save | `web $image npx vitest` |
| Lint | `web $image npm run lint` |
| Build | `web $image npm run build` |
| Browser tests of the built app | `web $image npx playwright test` |

`--network none` keeps npm from a registry on the internet, which could give a version that the image lacks.

**The live page shows no change?** If the project is on a Windows drive, such as `/mnt/c` in WSL, Vite does not hear of
changes there. Keep the project in the Linux home folder. Not tested here: Vite's setting `server.watch.usePolling`.

## With your own API

Let Vite pass the calls on. Name the API in `vite.config.mts` as you would without SPT:

```js
  server: { proxy: { "/api": "http://127.0.0.1:8000" } },
```

Then start the live page in a terminal. It names each address in your settings and asks once whether the page may reach it:

```bash
spt run web --live
```

| Your API | What to write |
|---|---|
| Runs on this machine | `http://127.0.0.1:8000`, or `http://localhost:8000` |
| Runs in a container | `http://NAME:8000`, with the name of the container or of its service in Docker Compose. Start it before the page |
| Uses WebSockets | `"/live": { target: "ws://127.0.0.1:8000", ws: true }` |

- **The API is down?** The page starts all the same, and a call gets a 502 that names the address. With `https`, the page's output in the terminal names it. On this machine you can start
  the API later, without a new start of the page.
- **After a change of the address,** end the page and start it again. A new address, or a moved project, asks again.
- **An agent** gets only what you said yes to. For a new address its answer has the gap `API_NOT_ALLOWED`, with the line for you. `API_NOT_READ` means that Vite did not answer for your settings.
- **The browser tests of `spt run web` have no network.** Let them [answer for the API](../../examples/react-app/e2e/app.spec.ts).
  To test with the real one, give the address of the live page: `spt browser-tests --address http://127.0.0.1:5173`.

SPT reaches what `server.proxy` names, and nothing else. A page that calls its API by the full address does that from your browser, so
the API has to allow it (CORS).

## Serve the finished app

`npm run build` writes `dist/` into your project. The files belong to you and everyone may read them, so an API or a web
server can serve that folder directly. Nothing has to be copied out of a container.

If your app uses `react-router-dom`, let the server answer `index.html` for every address that is neither a file nor part
of the API. Otherwise a reload of a page such as `/findings/12` gives 404.

If `dist/` or `node_modules/` belongs to root, an earlier run had no `--user`. Give the folder back to yourself once:

```bash
sudo chown -R "$(id -u):$(id -g)" dist node_modules
```

## Bring an app from elsewhere

**First its packages.** The image has one or two versions of each. If yours asks for others, npm stops with `ETARGET`, `ERESOLVE` or
`ENOTCACHED`. This takes the versions of the image. Commit `package.json` before, so that you can go back. `web` and `$image` here and below are [from this block](#every-day):

```bash
web $image node -e '
  const app = JSON.parse(fs.readFileSync("package.json"));
  for (const list of [app.dependencies, app.devDependencies])
    for (const name in list) if (/^[~^<>= ]*\d/.test(list[name])) list[name] = "*";
  fs.writeFileSync("package.json", JSON.stringify(app, null, 2) + "\n");'
rm -rf node_modules package-lock.json
spt run web
```

`This image does not have NAME` names a package that it lacks: [take another one](frontend-choose-packages.md#find-it-by-job).

**Then its settings.** These are the usual places where it stops next:

| You see | Change |
|---|---|
| `directly as a PostCSS plugin` | It was made for Tailwind 3. Remove `postcss.config` and `tailwind.config`, run `web --network none $image npm install -D @tailwindcss/vite`, add `tailwindcss()` of `@tailwindcss/vite` to the plugins in [the Vite settings](../../examples/react-app/vite.config.mts), and put `@import "tailwindcss";` in place of the three `@tailwind` lines. Own colors go into the CSS: `@theme { --color-brand: #36a; }` |
| `Playwright Test did not expect test() to be called here` | Vitest took the browser tests. Name the unit tests in the Vite settings: `test: { include: ["src/**/*.test.{ts,tsx}"] }` |
| `Chromium distribution 'chrome' is not found` | Remove `channel: "chrome"` from the Playwright settings. The image has Chromium |
| `Executable doesn't exist at /ms-playwright/webkit-...` | Remove the project `webkit`. The image has no WebKit |
| `Failed to install browsers` | Remove `playwright install` from your scripts. The browsers are in the image |

## Move an app to newer packages

An app installs exactly the versions in its own `package-lock.json`, and all of them must be in the image. The image has two sets:

| Lockfile in `/opt/spt-frontend/package/` | Versions |
|---|---|
| `package-lock.json` | The current ones. New apps start here |
| `package-lock-1.0.json` | Those of SPT 1.0, so that an app from 1.0 builds without a change. It goes with `package-1.0.json`: npm refuses it beside the current `package.json` |

A vulnerability scan of `package-lock-1.0.json`, or of an app that uses it, names `minimatch` 11.0.13 and
`@isaacs/nonrecursive-glob-match` 1.1.0, for example with [GHSA-p9q2-3w37-w9wr](https://github.com/advisories/GHSA-p9q2-3w37-w9wr).
Only the lint tools use them, and no built page has them. They stay, because that lockfile promises the versions of 1.0. The current lockfile
has repaired versions.

To move, take the new lockfile with [`web` and `$image`](#every-day), install, and then [change what the new versions ask for](../../MIGRATING-2.0.md#frontend-packages):

```bash
cp package-lock.json package-lock.before.json
web $image cp /opt/spt-frontend/package/package-lock.json .
web $image npm ci --offline --ignore-scripts
```

To go back, copy `package-lock.before.json` over `package-lock.json` and install again.

This works while `package.json` allows the new versions, as the one of this repository does. If yours names versions,
change those too: npm says which one does not fit.

**An app with older versions than 1.0** fails with `ENOTCACHED`. If you still have the image that it was made with, take its
packages along. This copies them to `~/old-npm-cache` and installs from there:

```bash
old=$(docker create OLD_IMAGE)
docker cp "$old:/opt/spt-frontend/npm-cache" ~/old-npm-cache
docker rm "$old"
web -v ~/old-npm-cache:/old-cache -e npm_config_cache=/old-cache $image npm ci --offline --ignore-scripts
```

Loading a new image takes the name `:latest` away from the old one. To keep the old one, give it a name of its own first,
with `docker tag`.
