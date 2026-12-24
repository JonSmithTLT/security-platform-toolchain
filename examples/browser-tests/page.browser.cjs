const path = require("node:path");
const { expect, test } = require("@playwright/test");

test("shows the release that you pick", async ({ page }) => {
  await page.goto(`file://${path.join(__dirname, "page.html")}`);
  await page.getByLabel("Release").selectOption("1.9");
  await page.getByRole("button", { name: "Show" }).click();
  // Set WRONG=1 to see what a failing test looks like.
  const expected = process.env.WRONG ? "Release 1.8 is ready" : "Release 1.9 is ready";
  await expect(page.getByRole("status")).toHaveText(expected);
});
