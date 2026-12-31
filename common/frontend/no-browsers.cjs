// For the recipe of the image without browsers: node no-browsers.cjs SPT_VERSION
// Puts no-browser.sh where Playwright looks for each browser. Playwright itself is asked for the places, so a new version needs no
// change here. A project with another version looks elsewhere, and its error then has the name of this folder.
const fs = require("node:fs");
const path = require("node:path");
const { chromium, firefox } = require("/node_modules/playwright-core");

const folder = process.env.PLAYWRIGHT_BROWSERS_PATH;
const image = `registry.internal/security-platform/spt-frontend-browser:${process.argv[2] === "unknown" ? "latest" : process.argv[2]}`;
fs.writeFileSync("/opt/spt-frontend/no-browsers.txt", `SPT: this image has no browsers, and not the libraries that they need. Browsers from elsewhere don't start here.
Build the page here, and run the browser tests in the same folder with the image spt-frontend-browser:
  docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:$PWD" -w "$PWD" --shm-size 1g ${image} playwright test
`);

(async () => {
  for (const [kind, options] of [[chromium, {}], [chromium, { headless: false }], [firefox, {}]]) {
    const said = await kind.launch(options).then(() => "it started", (error) => error.message);
    const place = said.match(/Executable doesn't exist at ([^\r\n]+)/)?.[1];
    if (!place?.startsWith(`${folder}/`)) throw new Error(`Playwright does not say where it looks for ${kind.name()}: ${said}`);
    fs.mkdirSync(path.dirname(place), { recursive: true });
    fs.symlinkSync(`${__dirname}/no-browser.sh`, place);
  }
})();
