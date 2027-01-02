import { openSearchPanel } from "@codemirror/search";
import { Text } from "@codemirror/state";
import { Decoration, EditorView } from "@codemirror/view";
import { useEffect, useRef } from "react";
import { color, readCode } from "./code";

type Shown = { name: string; text: string; line: number };

/** Shows code in the colors of its language, which the name of the file says, with one line marked and in the middle. */
export default function CodeView({ name, text, line }: Shown) {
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
    color(view, name);
    shown.current = view;
    return () => view.destroy();
  }, [name, text, line]);
  return (
    <>
      <div className="bar">
        <button onClick={() => openSearchPanel(shown.current!)}>Find</button>
      </div>
      <div ref={parent} className="code" />
    </>
  );
}
