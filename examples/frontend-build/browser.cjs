// The mounted directory contains two production builds and the locked runner.
const fs = require("node:fs");
const http = require("node:http");
const crypto = require("node:crypto");
const { once } = require("node:events");

function check(condition, code) {
  if (!condition) throw new Error(code);
}

const expected = {
  compass: ["Compass 1.8 / build 41", "compass/1.8/notes.md · revision 6"],
  gauge: ["Gauge 1.8 / build 73", "gauge/1.8/notes.md · revision 9"],
};

const controls = {
  stale: { status: 200, path: "current/compass.json" },
  blank: { status: 200, body: "" },
  // Keep the valid Gauge payload so only the HTTP status can trigger rejection.
  failed: { status: 503, path: "current/gauge.json" },
};

async function checkLookup(page, request, fault) {
  const finished = await page.waitForEvent("requestfinished", candidate => candidate === request)
    .catch(() => null);
  check(finished, "incomplete_lookup");
  const response = await finished.response();
  check(response?.status() === (fault === "failed" ? 503 : 200), "wrong_lookup_status");
}

async function select(page, id, fault) {
  const selectBox = page.getByRole("combobox", { name: "Release" });
  const button = page.getByRole("button", { name: "Show details" });
  const article = page.getByRole("article");
  await selectBox.selectOption(id);
  check(await article.count() === 0, "stale_selection");

  // Hold the response so an early success cannot hide an enabled submit or an old result.
  const url = new URL("/" + id + ".json", page.url()).href;
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route(url, async route => {
    await held;
    if (fault) return route.fulfill(controls[fault]);
    return route.continue();
  }, { times: 1 });

  let completion;
  try {
    const [request] = await Promise.all([
      page.waitForRequest(url), id === "compass" ? button.press("Enter") : button.click(),
    ]);
    await page.locator('section[aria-busy="true"]').waitFor();
    await page.keyboard.press("Enter");
    check(await button.isDisabled() && await selectBox.isDisabled() && await article.count() === 0,
          "pending_selection");
    // Observe this exact request before releasing it, independently of the busy flag.
    completion = checkLookup(page, request, fault);
  } finally {
    release();
  }
  await completion;
  await page.locator('section[aria-busy="false"]').waitFor();
  if (fault) {
    check(await article.count() === 0 && await page.getByRole("alert").innerText() === "Could not verify Gauge 1.8.",
          "accepted_" + fault);
    return;
  }

  const label = article.getByRole("heading");
  const cite = article.locator("cite");
  const text = await label.innerText();
  const citation = await cite.innerText();
  check(await label.isVisible() && await cite.isVisible() && await selectBox.inputValue() === id &&
        await article.getAttribute("data-release") === id, "wrong_identity");
  check(text === expected[id][0] && citation === expected[id][1], "wrong_content");
  check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "horizontal_overflow");
  return { id, text, citation };
}

async function exercise(browser, site, width) {
  const context = await browser.newContext({ serviceWorkers: "block", viewport: { width, height: 800 } });
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const id = process.env.SPT_BUILD_ID + "-" + site;
  const failures = [];
  const requests = [];
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    failures.push("unexpected_request");
    return route.abort();
  });
  page.on("pageerror", () => failures.push("page_error"));
  page.on("request", request => {
    if (request.resourceType() === "fetch") requests.push(new URL(request.url()).pathname);
  });

  // Serve a closed set of output files. Never expose the project or node_modules.
  const files = new Map();
  for (const file of fs.readdirSync(site, { recursive: true })) {
    const type = { html: "text/html", css: "text/css", js: "text/javascript", json: "application/json" }[file.split(".").pop()];
    if (type) files.set(file === "index.html" ? "/" : "/" + file, { type, body: fs.readFileSync(site + "/" + file) });
  }
  const server = http.createServer((req, res) => {
    const file = files.get(req.url);
    if (!file) return res.writeHead(404).end();
    res.writeHead(200, { "Content-Type": file.type + "; charset=utf-8", "Cache-Control": "no-store" });
    res.end(file.body);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = "http://127.0.0.1:" + server.address().port;
  try {
    await page.goto(origin);
    const stamp = page.locator("footer code");
    check(await stamp.innerText() === id && await stamp.isVisible(), "wrong_build");
    const color = await page.locator("button").evaluate(el => getComputedStyle(el).backgroundColor);
    check(color === "rgb(18, 98, 83)", "missing_styles");
    const releases = [await select(page, "compass"), await select(page, "gauge")];
    const faults = site === "current" ? Object.keys(controls) : [];
    for (const fault of faults) {
      await select(page, "compass");
      await select(page, "gauge", fault);
    }
    check(requests.join(",") === Array(1 + faults.length).fill("/compass.json,/gauge.json").join(","),
          "unexpected_lookup");
    check(!failures.length, failures[0]);
    return { id, width, releases, controls: faults };
  } finally {
    await context.close();
    server.close();
  }
}

async function run() {
  const { chromium } = require("playwright");
  const playwright = require("playwright/package.json").version;
  const registry = require("./node_modules/playwright-core/browsers.json");
  const { revision, browserVersion } = registry.browsers.find(row => row.name === "chromium");
  const file = chromium.executablePath();
  check(file.startsWith("/ms-playwright/chromium-" + revision + "/") && fs.existsSync(file), "missing_browser");
  const sha256 = crypto.createHash("sha256");
  for await (const data of fs.createReadStream(file)) sha256.update(data);
  const browser = await chromium.launch({ headless: true, executablePath: file, timeout: 15000 });
  try {
    check(browser.version() === browserVersion, "browser_mismatch");
    const views = [];
    for (const [site, width] of [["first", 1280], ["current", 1280], ["current", 375]]) {
      views.push(await exercise(browser, site, width));
    }
    return { node: process.version, playwright, chromium: browserVersion, revision,
             executable_sha256: sha256.digest("hex"), views };
  } finally {
    await browser.close();
  }
}

module.exports = { checkLookup, controls };
if (require.main === module) {
  run().then(result => console.log(JSON.stringify(result)), error => {
    console.log(JSON.stringify({ failure: /^[a-z_]+$/.test(error.message) ? error.message : "browser_check_failed" }));
    process.exitCode = 1;
  });
}
