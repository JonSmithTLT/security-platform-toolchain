import { Text } from "@codemirror/state";
import { Decoration, EditorView } from "@codemirror/view";
import { useEffect, useRef } from "react";
import { readCode } from "./code";

/** Shows C code with one line marked and in the middle. */
export default function CodeView({ text, line }: { text: string; line: number }) {
  const parent = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const doc = Text.of(text.split("\n"));
    const { from } = doc.line(Math.min(Math.max(1, line), doc.lines));
    const view = new EditorView({
      parent: parent.current!,
      doc,
      extensions: [
        readCode("Code"),
        EditorView.decorations.of(Decoration.set(Decoration.line({ class: "marked" }).range(from))),
      ],
      scrollTo: EditorView.scrollIntoView(from, { y: "center" }),
    });
    return () => view.destroy();
  }, [text, line]);
  return <div ref={parent} className="code" />;
}
