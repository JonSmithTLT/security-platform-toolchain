import { type Editor, EditorContent, useEditor } from "@tiptap/react";
import { useEffect, useState } from "react";
import { nonce } from "./nonce";
import { extensions, pasteInCell, read, write } from "./note-format";

type Props = {
  text: string;
  /** What a screen reader calls the text box. */
  name?: string;
  onSave: (text: string) => Promise<void>;
  /** Says when there is text that is not saved, and when it is. */
  onUnsaved?: (unsaved: boolean) => void;
};

const HELP =
  "It can help to put a space between bold text and the letters beside it, or some text between two lists.";

const actions: [string, (editor: Editor) => void][] = [
  ["Bold", (editor) => editor.chain().focus().toggleBold().run()],
  ["Code", (editor) => editor.chain().focus().toggleCode().run()],
  ["Heading", (editor) => editor.chain().focus().toggleHeading({ level: 2 }).run()],
  ["List", (editor) => editor.chain().focus().toggleBulletList().run()],
  ["Tasks", (editor) => editor.chain().focus().toggleTaskList().run()],
];

function Writing({ content, onSave, onUnsaved, name = "Note" }: { content: object } & Omit<Props, "text">) {
  const [state, setState] = useState("");
  const [saving, setSaving] = useState(false);
  const [unsaved, setUnsaved] = useState(false);
  const editor = useEditor({
    extensions,
    content,
    injectNonce: nonce(), // Without it, a strict policy blocks the styles of Tiptap.
    editorProps: {
      handlePaste: pasteInCell,
      attributes: { "aria-label": name, role: "textbox", "aria-multiline": "true" },
    },
    onUpdate: () => {
      setState("Not saved yet");
      setUnsaved(true);
    },
  });
  useEffect(() => {
    onUnsaved?.(unsaved);
    const ask = (e: BeforeUnloadEvent) => e.preventDefault(); // The browser asks before it closes the page.
    if (unsaved) addEventListener("beforeunload", ask);
    return () => removeEventListener("beforeunload", ask);
  }, [unsaved, onUnsaved]);
  const save = async () => {
    const sent = editor.state.doc;
    const result = write(sent.toJSON());
    if ("lost" in result)
      return setState(`Not saved. Markdown has no form for this part: ${result.lost}. ${HELP}`);
    setSaving(true);
    setState("Saving");
    try {
      await onSave(result.text);
      const isLast = editor.state.doc.eq(sent);
      setUnsaved(!isLast);
      setState(isLast ? "Saved" : "Not saved yet");
    } catch (error) {
      setState(`Not saved. ${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  };
  return (
    <>
      <div className="bar">
        {actions.map(([name, run]) => (
          <button key={name} onClick={() => run(editor)}>
            {name}
          </button>
        ))}
        <button onClick={save} disabled={saving}>
          Save
        </button>
        <span role="status">{state}</span>
      </div>
      <EditorContent editor={editor} className="note" />
    </>
  );
}

/** Edits Markdown. It hands the text over with Save, and keeps nothing itself. */
export default function NoteEditor({ text, ...rest }: Props) {
  const [note] = useState(() => read(text));
  if ("content" in note) return <Writing content={note.content} {...rest} />;
  return (
    <>
      <p role="alert">
        This note has {note.lost}. The editor would lose or change it, so the note stays as it is.
      </p>
      <section aria-label="The note as it is">
        <pre>{text}</pre>
      </section>
    </>
  );
}
