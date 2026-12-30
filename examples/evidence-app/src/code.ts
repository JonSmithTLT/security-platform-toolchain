import { cpp } from "@codemirror/lang-cpp";
import { foldGutter, foldKeymap, HighlightStyle, syntaxHighlighting } from "@codemirror/language";
import { highlightSelectionMatches, search, searchKeymap } from "@codemirror/search";
import { EditorState } from "@codemirror/state";
import { EditorView, keymap, lineNumbers } from "@codemirror/view";
import { tags } from "@lezer/highlight";
import { nonce } from "./nonce";

const colors = HighlightStyle.define([
  { tag: tags.keyword, color: "#8a1c9c" },
  { tag: tags.typeName, color: "#0b57a4" },
  { tag: tags.number, color: "#0b57a4" },
  { tag: tags.string, color: "#1c6b2b" },
  { tag: tags.comment, color: "#666666" },
  { tag: tags.processingInstruction, color: "#8a4b00" },
]);

/** C and C++ to read: colors, line numbers, folding, and Ctrl-F, which also finds what is not on the screen. */
export const readCode = (name: string) => [
  EditorView.cspNonce.of(nonce()), // Without it, a strict policy blocks the styles of CodeMirror.
  EditorState.readOnly.of(true),
  EditorView.contentAttributes.of({ "aria-label": name }),
  lineNumbers(),
  foldGutter(),
  search({ top: true }),
  highlightSelectionMatches(),
  keymap.of([...searchKeymap, ...foldKeymap]),
  cpp(),
  syntaxHighlighting(colors),
];
