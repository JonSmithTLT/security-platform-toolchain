// The built app in both browsers. The tests answer its requests, so it needs no server of its own.
const { test, expect } = require("@playwright/test");

test.beforeEach(async ({ page }) => {
  const parts = [
    { name: "Bolt", stock: 4 },
    { name: "Gear", stock: 9 },
  ];
  await page.route("**/api/parts", (route) => {
    if (route.request().method() === "POST") parts.push(route.request().postDataJSON());
    return route.fulfill({ json: parts });
  });
});

test("Tailwind styles the page", async ({ page }) => {
  await page.goto("/");
  const button = page.getByRole("button", { name: "Add part" });
  await expect(button).toHaveCSS("background-color", "rgb(18, 98, 83)");
  await expect(button).toHaveCSS("border-radius", "8px");
  const columns = () =>
    page.getByRole("list").evaluate((el) => getComputedStyle(el).gridTemplateColumns.split(" ").length);
  await page.setViewportSize({ width: 1280, height: 800 });
  await expect.poll(columns).toBe(3);
  await page.setViewportSize({ width: 375, height: 800 });
  await expect.poll(columns).toBe(1);
  await button.click();
  await expect(page.getByRole("dialog")).toHaveCSS("animation-name", "enter");
});

test("add a part and open its page", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Add part" }).click();
  await page.getByLabel("Name").fill("Nut");
  await page.getByLabel("Stock").fill("-1");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("alert")).toHaveText("Stock can't be negative");
  await page.getByLabel("Stock").fill("12");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("listitem")).toHaveText(["Bolt: 4", "Gear: 9", "Nut: 12"]);
  await page.getByRole("link", { name: "Gear" }).click();
  await expect(page.getByRole("heading", { level: 2 })).toHaveText("Gear, 9 in stock");
  await page.reload();
  await expect(page.getByRole("heading", { level: 2 })).toHaveText("Gear, 9 in stock");
});
