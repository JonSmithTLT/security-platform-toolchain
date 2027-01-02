# Work on a web app every day

**Bottom line:** one shell function runs every npm command of your app in the
[frontend image](../images/frontend-node-toolchain.md), without internet. A saved change shows in
your browser at once, and the finished app is an ordinary folder in your project.

You need the images `frontend-node-toolchain` and, for browser tests,
[`frontend-browser`](../images/frontend-browser.md).

**Only the live page?** `spt run web --live` in the folder of your app shows it, and brings the packages first. `spt run web` builds and tests the app.
Neither needs the function below. [All about these two](runs.md).

## Start

Paste this in the folder of your app. It holds the app's `package.json` and
`package-lock.json`. For a new app, [start from the files in this repository](../images/frontend-node-toolchain.md#use-it-on-your-own-work).

```bash
app=$PWD
node=registry.internal/security-platform/spt-frontend-node-toolchain:latest
browser=registry.internal/security-platform/spt-frontend-browser:latest
web() {
    docker run --rm -i$([ -t 0 ] && echo t) --init --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$app:$app" -w "$app" "$@"
}
```

## The routine

| Step | Command |
|---|---|
| Install, once and after each change of the lockfile | `web $node npm ci --offline --ignore-scripts` |
| Work, with a live page at http://127.0.0.1:5173 | `web -p 127.0.0.1:5173:5173 $node npx vite --host 0.0.0.0` |
| Unit tests that run again on each save | `web $node npx vitest` |
| Types and lint | `web $node bash -c 'npm run typecheck && npm run lint'` |
| Build | `web $node npm run build` |
| Browser tests of the built app | `web $browser npx playwright test` |

Ctrl-C stops the live page and the tests that wait for a save. The install takes about 15 seconds, and the others a few
seconds in [the sample app](../../examples/react-app/).

**The live page shows no change?** If the project is on a Windows drive, such as `/mnt/c` in WSL, Vite does not hear of
changes there. Keep the project in the Linux home folder. Not tested here: Vite's setting `server.watch.usePolling`.

## With your own API

Let Vite pass the requests on. If the API listens on port 8000 of the same machine, add this to `vite.config.mts`:

```js
  server: { proxy: { "/api": "http://127.0.0.1:8000" } },
```

A container has its own `127.0.0.1`, so share the machine's network with it:

```bash
web --network host $node npx vite --host 127.0.0.1
```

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

An app that was made with other versions stops at its old settings after it has SPT's packages. These are the usual places:

| You see | Change |
|---|---|
| `directly as a PostCSS plugin` | It was made for Tailwind 3. Remove `postcss.config` and `tailwind.config`, add `tailwindcss()` of `@tailwindcss/vite` to the plugins in [the Vite settings](../../examples/react-app/vite.config.mts), and put `@import "tailwindcss";` in place of the three `@tailwind` lines. Own colors go into the CSS: `@theme { --color-brand: #36a; }` |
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

To move, take the new lockfile, install, and then [change what the new versions ask for](../../MIGRATING-2.0.md#frontend-packages):

```bash
cp package-lock.json package-lock.before.json
web $node cp /opt/spt-frontend/package/package-lock.json .
web $node npm ci --offline --ignore-scripts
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
web -v ~/old-npm-cache:/old-cache -e npm_config_cache=/old-cache $node npm ci --offline --ignore-scripts
```

Loading a new image takes the name `:latest` away from the old one. To keep the old one, give it a name of its own first,
with `docker tag`.
