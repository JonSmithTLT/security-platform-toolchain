import { expect, test } from "vitest";
import { lineDiff } from "./line-diff";

let seed = 1;
const random = (below: number) => (seed = (seed * 48271) % 2147483647) % below;

test("the changes turn the first text into the second", () => {
  const text = () =>
    Array.from({ length: random(8) }, () => ["", "a", "b", "int a;", "}"][random(5)]).join("\n");
  for (let i = 0; i < 3000; i++) {
    const [a, b] = [text(), text()];
    let [result, at] = ["", 0];
    for (const { fromA, toA, fromB, toB } of lineDiff(a, b)) {
      result += a.slice(at, fromA) + b.slice(fromB, toB);
      at = toA;
    }
    expect(result + a.slice(at)).toBe(b);
  }
});

test("only the lines that differ are marked", () => {
  /** The lines that have a letter in one of the ranges. */
  const marked = (lines: string[], ranges: [number, number][]) => {
    let at = 0;
    return lines.filter((line) => {
      const [from, to] = [at, at + line.length];
      at = to + 1;
      return ranges.some(([start, end]) => start < to && end > from);
    });
  };
  for (let i = 0; i < 1000; i++) {
    const before = Array.from({ length: 30 }, (_, n) => `line ${n}`);
    const after = before.flatMap((line, n) => {
      const what = random(12);
      if (what === 0) return [];
      if (what === 1) return [`new ${n}`];
      return what === 2 ? [line, `more ${n}`, `yet more ${n}`] : [line];
    });
    const changes = lineDiff(`${before.join("\n")}\n`, `${after.join("\n")}\n`);
    const old = changes.map(({ fromA, toA }): [number, number] => [fromA, toA]);
    const now = changes.map(({ fromB, toB }): [number, number] => [fromB, toB]);
    expect(marked(before, old)).toEqual(before.filter((line) => !after.includes(line)));
    expect(marked(after, now)).toEqual(after.filter((line) => !before.includes(line)));
  }
});

test("two files that differ everywhere do not hold the page for long", () => {
  const lines = Array.from({ length: 10_000 }, (_, i) => `line ${i};`);
  const start = performance.now();
  expect(lineDiff(lines.join("\n"), lines.toReversed().join("\n"))).not.toEqual([]);
  expect(performance.now() - start).toBeLessThan(4000);
});
