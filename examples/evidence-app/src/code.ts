import {
  foldGutter,
  foldKeymap,
  HighlightStyle,
  LanguageDescription,
  syntaxHighlighting,
} from "@codemirror/language";
import { languages } from "@codemirror/language-data";
import { highlightSelectionMatches, search, searchKeymap } from "@codemirror/search";
import { Compartment, EditorState } from "@codemirror/state";
import { EditorView, keymap, lineNumbers } from "@codemirror/view";
import { tags } from "@lezer/highlight";
import { nonce } from "./nonce";

const colors = HighlightStyle.define([
  { tag: [tags.keyword, tags.tagName], color: "#8a1c9c" },
  { tag: tags.typeName, color: "#0b57a4" },
  { tag: [tags.number, tags.bool, tags.null], color: "#0b57a4" },
  { tag: tags.string, color: "#1c6b2b" },
  { tag: tags.comment, color: "#666666" },
  { tag: tags.processingInstruction, color: "#8a4b00" },
]);

const language = new Compartment();

/** Colors a file by the language that its name says, such as main.c, tool.py or Dockerfile. The browser loads that one language now.
 *  A name that says none leaves the text as it is. */
export function color(view: EditorView, file: string) {
  const found = LanguageDescription.matchFilename(languages, file.split("/").pop()!);
  found?.load().then((its) => view.dispatch({ effects: language.reconfigure(its) }), console.error);
}

/** Code to read: colors after color(), line numbers, folding, and Ctrl-F, which also finds what is not on the screen. */
export const readCode = (name: string) => [
  EditorView.cspNonce.of(nonce()), // Without it, a strict policy blocks the styles of CodeMirror.
  EditorState.readOnly.of(true),
  EditorView.contentAttributes.of({ "aria-label": name }),
  lineNumbers(),
  foldGutter(),
  search({ top: true }),
  highlightSelectionMatches(),
  keymap.of([...searchKeymap, ...foldKeymap]),
  language.of([]),
  syntaxHighlighting(colors),
];
