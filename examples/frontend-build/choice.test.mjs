import { expect, test } from "vitest";
import { validate } from "./choice.mjs";
import compass from "./public/compass.json";
import gauge from "./public/gauge.json";

test("each release opens the right document", () => {
  expect(validate("compass", compass).revision).toBe(6);
  expect(validate("gauge", gauge).revision).toBe(9);
});

test("same version cannot legitimize a stale ID or citation", () => {
  expect(() => validate("gauge", compass)).toThrow();
  expect(() => validate("gauge", { ...gauge, source: compass.source })).toThrow();
});
