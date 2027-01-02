// Prints what JavaScript made of each string. A value prints as {}.
import { writeSync } from "node:fs";

export const value = "{}";
const half = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

export function say(text) {
  if (text && typeof text === "object") Object.entries(text).flat().forEach(say);
  else if (typeof text === "string") {
    writeSync(1, text.replace(half, (unit) => "\\u" + unit.charCodeAt(0).toString(16)) + "\x1e");
  }
}

// What a compiler makes of a tag. Another tag ends a text.
export const Fragment = "";
export function h(tag, attributes, ...children) {
  Object.values(attributes ?? {}).forEach(say);
  let text = "";
  for (const child of children.flat()) {
    if (typeof child === "string") text += child;
    else {
      say(text.trim());
      text = "";
    }
  }
  say(text.trim());
  return null;
}
