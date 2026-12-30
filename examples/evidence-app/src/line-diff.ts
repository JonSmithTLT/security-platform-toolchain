import { Change, diff, presentableDiff } from "@codemirror/merge";

/** After this time, the rest is marked in larger parts than needed, so that the page doesn't stand still for long. */
export const LIMIT = 2000; // ms

/**
 * Compares whole lines first, and then the letters inside each changed part. The comparison that CodeMirror has of its
 * own gives up early in a long file, and then marks everything between the first and the last change.
 */
export function lineDiff(a: string, b: string): readonly Change[] {
  const end = performance.now() + LIMIT;
  const timeout = () => Math.max(1, end - performance.now());
  const numbers = new Map<string, number>(); // Each different line gets a number, and each number one letter.
  const read = (text: string) => {
    const starts = [0];
    let letters = "";
    for (const line of text.split("\n")) {
      const number = numbers.get(line) ?? numbers.size;
      numbers.set(line, number);
      letters += String.fromCharCode(number);
      starts.push(starts.at(-1)! + line.length + 1);
    }
    return { starts, letters };
  };
  const [one, two] = [read(a), read(b)];
  if (numbers.size > 0xd800) return presentableDiff(a, b, { timeout: timeout() }); // There are only so many letters.
  return diff(one.letters, two.letters, { timeout: timeout() }).flatMap((change) => {
    let fromA = one.starts[change.fromA];
    let fromB = two.starts[change.fromB];
    const toA = Math.min(a.length, one.starts[change.toA]);
    const toB = Math.min(b.length, two.starts[change.toB]);
    // Lines after the last one take the line break before them along.
    if (fromA > a.length) [fromA, fromB] = [a.length, fromB - 1];
    else if (fromB > b.length) [fromA, fromB] = [fromA - 1, b.length];
    if (fromA === toA || fromB === toB) return [new Change(fromA, toA, fromB, toB)];
    return presentableDiff(a.slice(fromA, toA), b.slice(fromB, toB), {
      scanLimit: 500,
      timeout: timeout(),
    }).map((part) => new Change(fromA + part.fromA, fromA + part.toA, fromB + part.fromB, fromB + part.toB));
  });
}
