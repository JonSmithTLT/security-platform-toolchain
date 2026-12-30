import { readFileSync } from "node:fs";
import { expect, test } from "vitest";

test("every package loads and is in packages.ts", async () => {
  const listed = [...readFileSync("src/packages.ts", "utf8").matchAll(/from "((?:@[^/"]+\/)?[^/"]+)/g)].map(
    (m) => m[1],
  );
  const { dependencies } = JSON.parse(readFileSync("package.json", "utf8"));
  // app.css loads tailwindcss-animate.
  const expected = Object.keys(dependencies).filter((name) => name !== "tailwindcss-animate");
  expect(listed.sort()).toEqual(expected.sort());
  const loaded = Object.values((await import("./packages")).packages);
  expect(loaded).toHaveLength(expected.length);
  for (const module of loaded) expect(Object.keys(module)).not.toEqual([]);
}, 60_000);
