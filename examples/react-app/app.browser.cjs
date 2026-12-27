// The built app in both browsers. The tests answer its requests, so it needs no server of its own.
const { test, expect } = require("@playwright/test");

let parts;

test.beforeEach(async ({ page }) => {
  parts = [
    { name: "Bolt", stock: 4 },
    { name: "Gear", stock: 9, needs: ["Bolt"] },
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

test("the overview sorts, filters, draws the stock and links the parts", async ({ page }) => {
  const problems = [];
  page.on("console", (message) => message.type() === "error" && problems.push(message.text()));
  page.on("pageerror", (error) => problems.push(String(error)));
  await page.goto("/");
  await page.getByRole("link", { name: "Overview" }).click();
  const names = page.locator("tbody td:first-child");
  await expect(names).toHaveText(["Bolt", "Gear"]);
  await page.getByRole("button", { name: "In stock" }).click();
  await expect(names).toHaveText(["Gear", "Bolt"]);
  await page.getByLabel("Filter").fill("bol");
  await expect(names).toHaveText(["Bolt"]);

  const bars = page.getByRole("region", { name: "Stock" }).locator(".recharts-bar-rectangle path");
  await expect(bars).toHaveCount(2);
  const [bolt, gear] = await bars.evaluateAll((all) => all.map((bar) => bar.getBBox().height));
  expect(gear / bolt).toBeCloseTo(9 / 4, 1);

  const node = (name) => page.locator(`.react-flow__node[data-id="${name}"]`);
  await expect(page.locator(".react-flow__edge-path")).toHaveCount(1);
  const place = async (name) => (await node(name).boundingBox()).y;
  expect(await place("Gear")).toBeLessThan(await place("Bolt"));
  await expect(node("Bolt")).toHaveCSS("border-top-width", "1px");
  await page.emulateMedia({ colorScheme: "dark" });
  await expect(node("Bolt")).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await node("Bolt").scrollIntoViewIfNeeded();
  const before = await node("Bolt").boundingBox();
  await page.mouse.move(before.x + 20, before.y + 10);
  await page.mouse.down();
  await page.mouse.move(before.x + 120, before.y + 10, { steps: 5 });
  await page.mouse.up();
  await expect.poll(async () => (await node("Bolt").boundingBox()).x - before.x).toBeGreaterThan(50);

  // New data from the server reaches the table and the graph.
  parts.push({ name: "Nut", stock: 1, needs: ["Bolt"] });
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await page.getByLabel("Filter").fill("");
  await expect(names).toHaveCount(3);
  await expect(page.locator(".react-flow__node")).toHaveCount(3);
  expect(problems).toEqual([]);
});
