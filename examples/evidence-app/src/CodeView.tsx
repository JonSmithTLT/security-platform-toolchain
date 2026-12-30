import { openSearchPanel } from "@codemirror/search";
import { Text } from "@codemirror/state";
import { Decoration, EditorView } from "@codemirror/view";
import { useEffect, useRef } from "react";
import { readCode } from "./code";

/** Shows C code with one line marked and in the middle. */
export default function CodeView({ text, line }: { text: string; line: number }) {
  const parent = useRef<HTMLDivElement>(null);
  const shown = useRef<EditorView>(null);
  useEffect(() => {
    const doc = Text.of(text.split("\n"));
    const { from } = doc.line(Math.min(Math.max(1, Math.floor(line) || 1), doc.lines));
    const view = new EditorView({
      parent: parent.current!,
      doc,
      extensions: [
        readCode("Code"),
        EditorView.decorations.of(Decoration.set(Decoration.line({ class: "marked" }).range(from))),
      ],
      scrollTo: EditorView.scrollIntoView(from, { y: "center" }),
    });
    shown.current = view;
    return () => view.destroy();
  }, [text, line]);
  return (
    <>
      <div className="bar">
        <button onClick={() => openSearchPanel(shown.current!)}>Find</button>
      </div>
      <div ref={parent} className="code" />
    </>
  );
}
