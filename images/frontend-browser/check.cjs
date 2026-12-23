// Start each browser of the image once, use a small page and take a picture. Run it in the folder with node_modules.
const http = require("node:http");
const { once } = require("node:events");
const playwright = require(process.cwd() + "/node_modules/playwright");
const { browsers } = require(process.cwd() + "/node_modules/playwright-core/browsers.json");

const page = `<!doctype html><meta charset="utf-8"><title>check</title>
<input aria-label="Name"><button onclick="document.querySelector('output').textContent =
  document.querySelector('input').value">Copy</button><output></output>`;

async function check(name, url, options) {
  const browser = await playwright[name].launch({ timeout: 30000, ...options });
  try {
    const expected = browsers.find(item => item.name === name).browserVersion;
    if (browser.version() !== expected) throw new Error(`${name} is ${browser.version()}, expected ${expected}`);
    const tab = await browser.newPage();
    await tab.goto(url);
    await tab.getByLabel("Name").fill("é 漢字");
    await tab.getByRole("button", { name: "Copy" }).click();
    const text = await tab.locator("output").innerText();
    if (text !== "é 漢字") throw new Error(`${name} shows the wrong text`);
    if ((await tab.screenshot()).length < 1000) throw new Error(`${name} made an empty picture`);
    console.log(`${name} ${expected} ok`);
  } finally {
    await browser.close();
  }
}

async function main() {
  const server = http.createServer((request, response) => {
    response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    response.end(page);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const url = `http://127.0.0.1:${server.address().port}/`;
  try {
    // The headless shell is Playwright's default. The full Chromium is what a caller gets by its path.
    await check("chromium", url, {});
    await check("chromium", url, { executablePath: playwright.chromium.executablePath() });
    await check("firefox", url, {});
  } finally {
    server.close();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
