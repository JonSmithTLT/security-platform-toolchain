// Run this local fixture with an explicitly staged Playwright and Chromium pair.
const fs = require("node:fs");
const { createRequire } = require("node:module");
const path = require("node:path");

class CheckError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function loadRunner() {
  const root = process.env.SPT_PLAYWRIGHT_DIR || "";
  try {
    if (!path.isAbsolute(root)) throw new Error();
    const expected = process.env.SPT_PLAYWRIGHT_VERSION ??
      require("../../requirements/frontend/package-lock.json").packages["node_modules/playwright"].version;
    const client = fs.realpathSync(path.join(root, "node_modules", "playwright"));
    const version = require(path.join(client, "package.json")).version;
    const core = require.resolve("playwright-core/package.json", { paths: [client] });
    // A package in an ancestor directory or NODE_PATH cannot travel with this runner.
    const modules = fs.realpathSync(path.join(root, "node_modules")) + path.sep;
    if (!client.startsWith(modules) || !fs.realpathSync(core).startsWith(modules)) {
      throw new Error();
    }
    if (typeof expected !== "string" || !expected || version !== expected || require(core).version !== expected) {
      throw new CheckError("RUNNER_MISMATCH", "Check the selected Playwright and playwright-core versions.");
    }
    const entry = require.resolve(client);
    if (!fs.realpathSync(entry).startsWith(modules) ||
        createRequire(entry).resolve("playwright-core/package.json") !== core) throw new Error();
    const metadata = require(path.join(path.dirname(core), "browsers.json"));
    const browserVersion = metadata.browsers.find(item => item.name === "chromium")?.browserVersion;
    if (!browserVersion) throw new Error();
    return { chromium: require(entry).chromium, version, browserVersion };
  } catch (error) {
    if (error instanceof CheckError) throw error;
    throw new CheckError("MISSING_RUNNER", "Set SPT_PLAYWRIGHT_DIR to the absolute project directory containing the staged node_modules.");
  }
}

async function exercise(browser, stale) {
  const context = await browser.newContext({ offline: true, serviceWorkers: "block" });
  let requests = 0;
  await context.route("**/*", route => {
    requests += 1;
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  await page.setContent(fs.readFileSync(path.join(__dirname, "release.html"), "utf8"));
  if (stale) await page.locator("form").evaluate(form => form.setAttribute("data-stale", ""));

  const release = page.getByRole("combobox", { name: "Release", exact: true });
  const show = page.getByRole("button", { name: "Show details", exact: true });
  const expected = [
    { id: "compass-18", label: "Compass 1.8", build: "41" },
    { id: "gauge-18", label: "Gauge 1.8", build: "73" },
  ];
  const verified = [];
  for (const item of expected) {
    await release.selectOption({ label: item.label });
    await show.click();
    const completed = verified.length + 1;
    const details = page.locator(`#details[data-completed="${completed}"][aria-busy="false"]`);
    await details.waitFor({ state: "visible" });
    const identity = await details.getAttribute("data-release-id");
    const text = await details.innerText();
    const selected = await release.inputValue();
    if (requests) throw new CheckError("UNEXPECTED_REQUEST", "The fixture attempted a network request.");
    const previous = verified.at(-1);
    if (selected === item.id && previous && identity === previous.id && text === previous.text) {
      throw new CheckError("STALE_RELEASE", "The completed update still shows the previous release and build.");
    }
    if (selected !== item.id || identity !== item.id || text !== item.label + " / build " + item.build) {
      throw new CheckError("INTERACTION_FAILED", "The selected release, returned ID and visible build must agree.");
    }
    verified.push({ id: identity, text });
  }
  if (requests) throw new CheckError("UNEXPECTED_REQUEST", "The fixture attempted a network request.");
  return verified;
}

async function run(args) {
  if (args.length > 1 || (args.length && args[0] !== "--stale")) {
    throw new CheckError("INVALID_ARGUMENTS", "Usage: node examples/frontend-browser-smoke/run.cjs [--stale]");
  }
  const executablePath = process.env.SPT_CHROMIUM_PATH || "";
  try {
    if (!path.isAbsolute(executablePath) || !fs.statSync(executablePath).isFile()) throw new Error();
    fs.accessSync(executablePath, fs.constants.X_OK);
  } catch {
    throw new CheckError("MISSING_BROWSER", "Set SPT_CHROMIUM_PATH to an absolute, executable Chromium file supplied offline.");
  }
  const runner = loadRunner();
  let browser;
  try {
    browser = await runner.chromium.launch({ executablePath, headless: true, timeout: 15000 });
  } catch {
    throw new CheckError("LAUNCH_FAILED", "Check Chromium's shared libraries, user permissions and writable temporary directory.");
  }
  try {
    const chromium = browser.version();
    if (chromium !== runner.browserVersion) {
      throw new CheckError("BROWSER_MISMATCH", `Expected Chromium ${runner.browserVersion}, launched ${chromium}.`);
    }
    const releases = await exercise(browser, args[0] === "--stale");
    return { playwright: runner.version, chromium, releases };
  } finally {
    await browser.close();
  }
}

// The one form of every SPT answer.
const answer = (data, error) => JSON.stringify({
  schema: "spt.answer/1", data_schema: data && "spt.browser-check/1", status: error ? "error" : "ok", gaps: [], next: null, data, error,
});

run(process.argv.slice(2)).then(
  result => console.log(answer(result, null)),
  failure => {
    const { code, message } = failure instanceof CheckError
      ? failure : new CheckError("INTERACTION_FAILED", "Check the fixture and its completion marker.");
    console.log(answer(null, { code, message, retry: "no" }));
    process.exitCode = code === "INVALID_ARGUMENTS" ? 2 : 1;
  },
);
