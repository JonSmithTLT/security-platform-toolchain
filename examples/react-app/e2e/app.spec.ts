// The built app in both browsers. The tests answer its requests, so it needs no server of its own.
import { expect, test } from "@playwright/test";
import type { Part } from "../src/parts";

let parts: Part[];

// A day must stay the same day where it is already tomorrow.
test.use({ timezoneId: "Pacific/Auckland" });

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
  await page.clock.setFixedTime("2027-01-15T12:00:00+13:00");
  await page.goto("/");
  await page.getByRole("button", { name: "Add part" }).click();
  await page.getByLabel("Name").fill("Nut");
  for (const wrong of ["", "-1", "1.5", "1e2"]) {
    await page.getByLabel("Stock").fill(wrong);
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("alert")).toHaveText("Give the stock as a whole number, 0 or more");
  }
  await page.getByLabel("Stock").fill("12");
  // The day with the keyboard alone: from today one day on, one week on and one month on.
  for (const key of ["Tab", "Enter"]) await page.keyboard.press(key);
  await expect(page.getByRole("button", { name: "Friday, January 15" })).toBeFocused();
  for (const key of ["ArrowRight", "ArrowDown", "PageDown"]) await page.keyboard.press(key);
  await expect(page.getByRole("button", { name: "Tuesday, February 23" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: "More arrive on: 2027-02-23" })).toBeFocused();
  for (const key of ["Tab", "Enter"]) await page.keyboard.press(key);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("listitem")).toHaveText(["Bolt: 4", "Gear: 9", "Nut: 12"]);
  await page.getByRole("link", { name: "Nut" }).click();
  await expect(page.getByText("More arrive on 2027-02-23")).toBeVisible();
  await page.goBack();
  await page.getByRole("link", { name: "Gear" }).click();
  await expect(page.getByRole("heading", { level: 2 })).toHaveText("Gear, 9 in stock");
  await page.reload();
  await expect(page.getByRole("heading", { level: 2 })).toHaveText("Gear, 9 in stock");
});

test("the overview sorts, filters, draws the stock and links the parts", async ({ page }) => {
  const problems: string[] = [];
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
  const [bolt, gear] = await bars.evaluateAll((all) =>
    all.map((bar) => (bar as SVGPathElement).getBBox().height),
  );
  expect(gear / bolt).toBeCloseTo(9 / 4, 1);

  const node = (name: string) => page.locator(`.react-flow__node[data-id="${name}"]`);
  await expect(page.locator(".react-flow__edge-path")).toHaveCount(1);
  const box = async (name: string) => (await node(name).boundingBox())!;
  expect((await box("Gear")).y).toBeLessThan((await box("Bolt")).y);
  await expect(node("Bolt")).toHaveCSS("border-top-width", "1px");
  await page.emulateMedia({ colorScheme: "dark" });
  await expect(node("Bolt")).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await node("Bolt").scrollIntoViewIfNeeded();
  const before = await box("Bolt");
  await page.mouse.move(before.x + 20, before.y + 10);
  await page.mouse.down();
  await page.mouse.move(before.x + 120, before.y + 10, { steps: 5 });
  await page.mouse.up();
  await expect.poll(async () => (await box("Bolt")).x - before.x).toBeGreaterThan(50);

  // New data from the server reaches the table and the graph.
  parts.push({ name: "Nut", stock: 1, needs: ["Bolt"] });
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await page.getByLabel("Filter").fill("");
  await expect(names).toHaveCount(3);
  await expect(page.locator(".react-flow__node")).toHaveCount(3);
  expect(problems).toEqual([]);
});
