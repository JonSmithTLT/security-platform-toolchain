# frontend-node-toolchain

**Bottom line:** builds and tests a React web app without internet. It has Node
22, npm and about 750 packages ready to install, so `npm ci` works on a machine
that can't reach the npm registry.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-frontend-node-toolchain:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user |
| **Network** | None to run it. Building the image needs internet |
| **Size** | 0.6 GB, or 260 MB to transfer. An installed project takes about 500 MB more |

## Use it for

**Short way in your project:** [`spt run web`](../tasks/runs.md).

- Installing, testing and building a web app with React, Vite, TypeScript, Tailwind and Vitest
- Looking at the built app in your own browser

To test the app in Chromium and Firefox, take [frontend-browser](frontend-browser.md).

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load frontend-node-toolchain
```

Or build it, which takes a few minutes and needs internet:

```bash
make frontend-npm-fetch
make frontend-node-toolchain
```

`docker image ls | grep frontend-node` shows it when it is there.

## First run

This copies a small React app, installs its packages, runs its two tests and
builds it, all without a network. It takes about 20 seconds. Paste it in the repository folder, which is
`~/spt` if you used the [SPT pack](../tasks/testing-pack.md#load-it).

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/frontend-node-toolchain
mkdir -p $try
cp -Ru --backup=numbered examples/frontend-build/. requirements/frontend/package.json \
    requirements/frontend/package-lock.json $try
docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$try:$try" -w "$try" \
    registry.internal/security-platform/spt-frontend-node-toolchain:latest \
    bash -c 'npm ci --offline --ignore-scripts && npm test && npm run build'
```

A good run has these lines:

```text
Tests  2 passed (2)
...
dist/index.html
...
✓ built in
```

The built app is in `dist/`. To see it, start a small server and open
http://127.0.0.1:4173 in your browser. Ctrl-C stops it.

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/frontend-node-toolchain
docker run --rm -it --init --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$try:$try" -w "$try" -p 127.0.0.1:4173:4173 \
    registry.internal/security-platform/spt-frontend-node-toolchain:latest \
    npx vite preview --host 0.0.0.0
```

## Use it on your own work

**In a project that you have,** `vite`, `vitest` and `npm install NAME` work at once.
[What is where in the images](../tasks/frontend-images.md) lists the rest, and tests the project in both browsers with one command.

**Without internet, your app can use only the packages and versions in the
image.** [Which package to use for what](../tasks/frontend-choose-packages.md)
lists them all. For a new app with all of them, start from the two files that came with it. In the repository folder:

```bash
mkdir -p MY_APP
cp requirements/frontend/package.json requirements/frontend/package-lock.json MY_APP
```

For an app with TypeScript, Tailwind, Radix, forms, unit tests and tests in both
browsers, copy `examples/react-app/` too. Its `vite.config.mts` shows the two plugins
that React and Tailwind need, and its `playwright.config.cjs` tests the built app.

For a graph, C code or an editor for notes, start from the
[evidence pages](../tasks/frontend-evidence-pages.md).

**To develop,** with a page that changes as you save, follow [work on a web app every day](../tasks/frontend-develop.md).

Then run your own npm scripts with the `docker run` of the first run, with
`try=$PWD/MY_APP` before it. To remove a package that you don't use, run this in
place of its last line, and then `npm ci` again:

```bash
    npm uninstall --package-lock-only --offline PACKAGE
```

To add a package that the image has, run `npm install --ignore-scripts NAME` there. For another one, [update the lockfile and the image](../tasks/frontend-packages.md#updating-the-cache)
on a machine with internet, and transfer the new image.

## Read the result

The output and the exit code are those of npm: 0 when all is well, and anything
else when a step failed. The steps after a failed one don't run.

A failed test shows `×` or `FAIL` with its name, and `dist/` keeps the build from
before. Your files, `node_modules` included, belong to you.

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `This image does not have NAME` | The package, or that version of it, isn't in the image, and no npm registry answers | Take one that `spt-frontend-version --packages` lists, or update the image |
| `npm error code ENOTCACHED` | The same, with `npm ci`: your lockfile names it | Use a version of the image: [move the app](../tasks/frontend-develop.md#move-an-app-to-newer-packages), or update the image |
| `can only install with an existing package-lock.json` | `npm ci` needs a lockfile | Run `npm install --ignore-scripts` once, which writes one |
| `Log files were not written` | npm wants to write its log into the image | Nothing. The real error is above it |
| `EACCES` or `permission denied` in your folder | It belongs to root after an older run | Remove `node_modules` as root once, and keep `--user` |
| `error while creating mount source path` | Docker can't open your folder | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- `--ignore-scripts` skips the install scripts of packages. All that the sample
  uses works without them. A package that needs its script may not.
- It has no `git`, Python or C compiler, so npm can't compile a native package.
- It has no `pnpm` command.

## More

- [Work on a web app every day](../tasks/frontend-develop.md), and move it to newer packages
- [Which package to use for what](../tasks/frontend-choose-packages.md), with versions and examples
- [Show a graph, C code and notes](../tasks/frontend-evidence-pages.md)
- [How to update the packages](../tasks/frontend-packages.md)
- [Move and check it as a verified delivery](../tasks/frontend-build.md)
- [Test the app in a browser](frontend-browser.md)
- [The recipe](../../images/frontend-node-toolchain/README.md)
