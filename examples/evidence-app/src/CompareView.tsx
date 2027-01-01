import { MergeView } from "@codemirror/merge";
import { useEffect, useRef, useState } from "react";
import { color, readCode } from "./code";
import { LIMIT, lineDiff } from "./line-diff";

/** The lines of a file, each with its line break, and what the comparison of the lines does not show. */
function readFile(text: string) {
  const lines = text.replace(/\r\n?/g, "\n");
  const [kind = "\n", other] = new Set(text.match(/\r\n|\r|\n/g));
  return {
    doc: lines === "" || lines.endsWith("\n") ? lines : `${lines}\n`,
    breaks: other
      ? "mixed line breaks"
      : { "\n": "Unix", "\r\n": "Windows", "\r": "old Mac" }[kind] + " line breaks",
    end: lines === "" || lines.endsWith("\n") ? "a line break at its end" : "no line break at its end",
  };
}

type Versions = { name: string; before: string; after: string };

/** Two versions of a file side by side. What is the same in both is folded away, and a click opens it. */
export default function CompareView({ name, before, after }: Versions) {
  const parent = useRef<HTMLDivElement>(null);
  const [status, setStatus] = useState("…");
  useEffect(() => {
    const [a, b] = [readFile(before), readFile(after)];
    const start = performance.now();
    const view = new MergeView({
      parent: parent.current!,
      a: { doc: a.doc, extensions: readCode("Before") },
      b: { doc: b.doc, extensions: readCode("After") },
      collapseUnchanged: { margin: 3 },
      diffConfig: { override: lineDiff },
    });
    for (const side of [view.a, view.b]) color(side, name);
    const count = view.chunks.length;
    const parts = [count === 1 ? "1 change" : `${count} changes`];
    for (const kind of ["breaks", "end"] as const)
      if (a[kind] !== b[kind]) parts.push(`The first has ${a[kind]}, the second has ${b[kind]}`);
    if (performance.now() - start > LIMIT)
      parts.push("The files differ so much that more is marked than has changed");
    setStatus(parts.join(". "));
    return () => view.destroy();
  }, [name, before, after]);
  return (
    <>
      <p role="status">{status}</p>
      <div ref={parent} className="code" />
    </>
  );
}
