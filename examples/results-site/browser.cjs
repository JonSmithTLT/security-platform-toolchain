// Opens the site in Chromium and writes down what a person sees: node browser.cjs URL FOLDER STEPS
// STEPS is JSON: [{"name": "first", "go": "#bug/KEY", "click": "Look for new data"}]. For each step, FOLDER gets a
// picture and a line in seen.json with the text of every element that has data-show.
const { writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { chromium } = require("playwright");

const [url, folder, steps] = process.argv.slice(2);

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1360, height: 900 }, deviceScaleFactor: 2 });
  const errors = [];
  page.on("pageerror", (error) => errors.push(String(error)));
  const seen = {};
  for (const step of JSON.parse(steps)) {
    if (step.dark) await page.emulateMedia({ colorScheme: "dark" });
    if (step.width) await page.setViewportSize({ width: step.width, height: 900 });
    if (step.go !== undefined) {
      await page.goto("about:blank");
      await page.goto(url + step.go);
    }
    await page.locator("main").waitFor();
    if (step.click) {
      await page.getByRole("button", { name: step.click }).click();
      await page.locator('[data-show="news"]:not(:empty), main ~ .missing, .missing + main').first().waitFor();
    }
    await page.waitForLoadState("networkidle");
    await page.locator(".wait").waitFor({ state: "detached" });
    await page.locator('[aria-busy="true"]').waitFor({ state: "detached" });
    seen[step.name] = await page.locator("[data-show]").evaluateAll((all) =>
      all.map((one) => ({
        show: one.dataset.show,
        text: one.textContent.trim(),
        ...(one.dataset.key && { key: one.dataset.key }),
        ...(one.dataset.code && { code: one.dataset.code }),
      })),
    );
    await page.screenshot({ path: join(folder, `${step.name}.png`), fullPage: true });
  }
  await browser.close();
  writeFileSync(join(folder, "seen.json"), JSON.stringify({ errors, seen }, null, 1));
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
