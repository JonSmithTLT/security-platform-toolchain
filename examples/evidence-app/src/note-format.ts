import { type Editor, getSchema, InputRule, type JSONContent, Node, nodePasteRule } from "@tiptap/core";
import { TaskItem, TaskList } from "@tiptap/extension-list";
import { TableCell, TableHeader, TableKit } from "@tiptap/extension-table";
import { MarkdownManager } from "@tiptap/markdown";
import { Fragment, Slice } from "@tiptap/pm/model";
import type { EditorView } from "@tiptap/pm/view";
import StarterKit from "@tiptap/starter-kit";

/** A source such as [E1] is one thing in the note. It can't be half deleted, and it is saved as it was. */
const Source = Node.create({
  name: "source",
  group: "inline",
  inline: true,
  atom: true,
  // The arrow keys step over it. Otherwise they choose it, and the next letter would replace it.
  selectable: false,
  addAttributes: () => ({ id: { default: "" } }),
  parseHTML: () => [{ tag: "span[data-source]", getAttrs: (el) => ({ id: el.getAttribute("data-source") }) }],
  renderHTML: ({ node }) => ["span", { "data-source": node.attrs.id, class: "source" }, node.attrs.id],
  markdownTokenName: "source",
  markdownTokenizer: {
    name: "source",
    level: "inline",
    start: (text: string) => text.search(/\[E\d+\]/),
    tokenize: (text: string) => {
      const [raw, id] = /^\[(E\d+)\](?!\()/.exec(text) ?? [];
      return raw === undefined ? undefined : { type: "source", raw, id };
    },
  },
  parseMarkdown: (token, helpers) => helpers.createNode("source", { id: token.id }),
  renderMarkdown: (node) => `[${node.attrs!.id}]`,
  // [E1] becomes a source when someone types or pastes it, too.
  addInputRules() {
    return [
      new InputRule({
        find: /\[(E\d+)\]$/,
        handler: ({ state, range, match }) =>
          void state.tr.replaceWith(range.from, range.to, this.type.create({ id: match[1] })),
      }),
    ];
  },
  addPasteRules() {
    const getAttributes = (match: RegExpMatchArray) => ({ id: match[1] });
    return [nodePasteRule({ find: /\[(E\d+)\](?!\()/g, type: this.type, getAttributes })];
  },
});

// A cell in Markdown is one line of text. So Enter makes a <br> there, and a cell takes no list and no heading.
const inCell = {
  priority: 1000,
  content: "paragraph",
  addKeyboardShortcuts() {
    const { editor, name } = this as unknown as { editor: Editor; name: string };
    return { Enter: () => editor.isActive(name) && editor.commands.setHardBreak() };
  },
};

/** Pasted lines stay together in the cell. Otherwise each goes into the next cell, over what is there. */
export function pasteInCell({ state, dispatch }: EditorView, _event: ClipboardEvent, slice: Slice): boolean {
  const { $from, $to } = state.selection;
  if (!$from.sameParent($to) || !/^table(Cell|Header)$/.test($from.node(-1)?.type.name ?? "")) return false;
  const { nodes } = state.schema;
  const lines: Fragment[] = [];
  slice.content.descendants((node) => {
    if (node.isTextblock && !node.type.spec.code) lines.push(node.content);
    else if (node.isTextblock)
      for (const line of node.textContent.split("\n"))
        lines.push(line ? Fragment.from(state.schema.text(line)) : Fragment.empty);
    return !node.isTextblock;
  });
  // Copied cells go into cells, if there is nothing beside their table.
  const onlyTable = slice.content.childCount === 1 && /^table/.test(slice.content.firstChild!.type.name);
  if (lines.length < 2 || onlyTable) return false;
  const parts = lines.flatMap((line, i) => [...(i ? [nodes.hardBreak.create()] : []), ...line.content]);
  const change = state.tr.replaceSelection(new Slice(Fragment.from(parts), 0, 0)).scrollIntoView();
  dispatch(change.setMeta("uiEvent", "paste")); // So that [E1] in it becomes a source.
  return true;
}

/** Two repairs to how Tiptap 3.35 handles code blocks in Markdown. */
const Starter = StarterKit.extend({
  addExtensions() {
    return this.parent!().map((extension) => {
      // Its own reader of numbered lists puts a space in front of the code in them. The one for "-" lists does not.
      if (extension.name === "orderedList")
        return (extension as Node).extend({
          markdownTokenizer: null as never,
          parseMarkdown: ({ type, ordered, start, items = [] }, helpers) =>
            type === "list" && ordered
              ? helpers.createNode("orderedList", start > 1 ? { start } : {}, helpers.parseChildren(items))
              : [],
        });
      if (extension.name !== "codeBlock") return extension;
      return (extension as Node).extend({
        // Code that has ``` in it needs a longer fence around it.
        renderMarkdown: ({ attrs, content = [] }: JSONContent) => {
          const code = content.map((part) => part.text).join("");
          const longest = Math.max(2, ...(code.match(/`+/g) ?? []).map((ticks) => ticks.length));
          const fence = "`".repeat(longest + 1);
          return `${fence}${attrs?.language ?? ""}\n${code}\n${fence}`;
        },
      });
    });
  },
});

/** What the editor can hold. Anything else in a note would get lost, so "read" refuses it. */
export const extensions = [
  Starter.configure({
    // It has the sign ++ in Markdown, so "i++ and j++" would be underlined.
    underline: false,
    // Otherwise "main.rs" becomes a link to a web site.
    link: { openOnClick: false, autolink: false, linkOnPaste: false },
  }),
  TableKit.configure({ tableCell: false, tableHeader: false }),
  TableCell.extend(inCell),
  TableHeader.extend(inCell),
  TaskList,
  TaskItem.configure({ nested: true }),
  Source,
];

const schema = getSchema(extensions);
const markdown = new MarkdownManager({ extensions });
const { Lexer, Parser } = markdown.instance;

type Token = { type: string; raw: string; [part: string]: unknown };
const lex = (text: string) => Lexer.lex(text) as unknown as Token[];
type Cell = { tokens: Token[] };

/** The parts of a token, and what only its cells or items hold. */
const inside = ({ tokens, items, header = [], rows = [] }: Token) => [
  ...((tokens ?? []) as Token[]),
  ...((items ?? []) as Token[]),
  ...[...(header as Cell[]), ...(rows as Cell[][]).flat()].flatMap((cell) => cell.tokens),
];
const everything = (tokens: Token[]): Token[] =>
  tokens.flatMap((token) => [token, ...everything(inside(token))]);

/** The names of the things in a note that the editor has no place for. */
function unknownParts(text: string): string[] {
  if (/^---\n[\w-]+:.*\n(.*\n)*?---(\n|$)/.test(text))
    return ["front matter (the lines between --- at its start)"];
  // The reader leaves out a second address with the same name.
  const letters = (part: string) => part.replace(/\s/g, "");
  if (
    letters(
      lex(text)
        .map(({ raw }) => raw)
        .join(""),
    ) !== letters(text)
  )
    return ["a link address that is there twice"];
  const all = everything(lex(text));
  const breaks = new Set(all.filter(({ type }) => type === "table").flatMap((table) => everything([table])));
  // An address that is written apart from its link moves into the link. Without a link, it would be gone.
  const label = (raw: string) => /\[([^\]]+)\](\[\])?$/.exec(raw)?.[1].toLowerCase().replace(/\s+/g, " ");
  const used = new Set(all.filter(({ type }) => type === "link").map(({ raw }) => label(raw)));
  return all.flatMap((token) => {
    const { type, raw } = token;
    if (type === "html" && !(breaks.has(token) && /^<br *\/?>$/i.test(raw))) return ["HTML"];
    if (type === "image") return ["a picture"];
    if (/^(text|link|def)$/.test(type) && !token.tokens && /\[\^[^\]\s]+\]/.test(raw)) return ["a footnote"];
    if (type === "link" && raw.startsWith("[^")) return ["a footnote"];
    if (type === "def" && (!used.delete(token.tag as string) || !token.tag))
      return [`a link address that nothing uses: ${raw.trim()}`];
    if (type === "code" && /\s/.test((token.lang as string) ?? ""))
      return ["a code block with more than its language"];
    // The reader puts spaces in place of it, and a copied Makefile would no longer work.
    if (type === "list" && /\t/.test(raw) && everything([token]).some(({ type }) => type === "code"))
      return ["a tab in the code of a list"];
    if (type === "table") {
      const cells = (row: string) =>
        row
          .trim()
          .replace(/^\||(?<!\\)\|$/g, "")
          .split(/(?<!\\)\|/).length;
      const wide = raw
        .trim()
        .split("\n")
        .slice(2)
        .find((row) => cells(row) > (token.header as Cell[]).length);
      if (wide) return [`a table row with more cells than the table has columns: ${wide.trim()}`];
    }
    return [];
  });
}

/** What the text looks like, without the spaces that make no difference. */
const look = (text: string) =>
  Parser.parse(Lexer.lex(text))
    .split(/(<pre>[^]*?<\/pre>)/)
    .map((part, i) =>
      i % 2
        ? part
        : part
            .replace(/<\/?p>/g, " ")
            .replace(/[ \t\n]+/g, " ")
            .replace(/ ?(<[^>]*>) ?/g, "$1")
            .trim(),
    )
    .join("");

const start = (text: string) => `“${text.trim().slice(0, 60)}”`;

/** Reads Markdown for the editor. Says what the editor would lose, and then gives no content. */
export function read(text: string): { content: JSONContent } | { lost: string } {
  const [part] = unknownParts(text);
  if (part) return { lost: part };
  const same = (markup: string) => {
    const again = write(markdown.parse(markup));
    return "text" in again && look(again.text) === look(markup);
  };
  if (same(text)) return { content: markdown.parse(text) };
  const changed = lex(text).find(({ type, raw }) => type !== "space" && type !== "def" && !same(raw));
  return { lost: `something that the editor writes in another way: ${start(changed?.raw ?? text)}` };
}

type Marks = JSONContent["marks"];
const isCode = (marks: Marks) => marks?.some((mark) => mark.type === "code");
const isEmpty = ({ type, content }: JSONContent) => type === "paragraph" && !content?.length;

/** The text without the spaces and breaks at its ends, and with the spaces outside of code. */
function tidyLine(line: JSONContent[]): JSONContent[] {
  const parts = line.flatMap((part) => {
    if (part.text === undefined || !isCode(part.marks)) return [part];
    const [, before, text, after] = /^(\s*)([^]*?)(\s*)$/.exec(part.text)!;
    return [
      { type: "text", text: before },
      { ...part, text },
      { type: "text", text: after },
    ];
  });
  const edge = (part?: JSONContent) => !part || part.type === "hardBreak";
  const kept = parts.map((part, i) => {
    if (part.text === undefined || isCode(part.marks)) return part;
    let { text } = part;
    if (edge(parts.slice(0, i).findLast(({ text }) => text !== ""))) text = text.trimStart();
    if (edge(parts.slice(i + 1).find(({ text }) => text !== ""))) text = text.trimEnd();
    return { ...part, text };
  });
  const full = kept.filter(({ text }) => text !== "");
  const from = full.findIndex((part) => !edge(part));
  return from < 0 ? [] : full.slice(from, full.findLastIndex((part) => !edge(part)) + 1);
}

/** The content in a form that Markdown has: no empty parts, no spaces at the end of a line, no bold sources. */
function tidy(node: JSONContent, parent?: JSONContent): JSONContent[] {
  if (/^(source|hardBreak)$/.test(node.type!)) return [{ ...node, marks: undefined }];
  if (node.type === "codeBlock" || !node.content) return [node];
  const content = node.content.flatMap((part) => tidy(part, node));
  if (node.type === "heading") {
    const line = content.map((part) => (part.type === "hardBreak" ? { type: "text", text: " " } : part));
    return [
      {
        ...node,
        content: tidyLine(line).map((p) => (p.text ? { ...p, text: p.text.replace(/\n/g, " ") } : p)),
      },
    ];
  }
  if (node.type === "paragraph") {
    const line = tidyLine(content);
    if (/^table/.test(parent?.type ?? "")) return [{ ...node, content: line }];
    // Two breaks after each other are a new paragraph.
    const lines: JSONContent[][] = [[]];
    line.forEach((part, i) => {
      if (part.type !== "hardBreak" || line[i + 1].type !== "hardBreak") lines.at(-1)!.push(part);
      else if (line[i - 1].type !== "hardBreak") lines.push([]);
    });
    return lines.map((some) => ({ ...node, content: tidyLine(some) }));
  }
  // A table in Markdown has heads in its first row and nowhere else, and no widths.
  if (node.type === "table") {
    const rows = content.map((row, i) => ({
      ...row,
      content: row.content?.map((cell) => ({ ...cell, type: i ? "tableCell" : "tableHeader" })),
    }));
    return [{ ...node, content: rows }];
  }
  if (node.type === "tableRow") return [{ ...node, content }];
  if (/^table/.test(node.type!)) return [{ ...node, attrs: { ...node.attrs, colwidth: null }, content }];
  const goes = ({ type, content }: JSONContent) =>
    /List$|^blockquote$/.test(type!) ? !content!.length : /Item$/.test(type!) && content!.every(isEmpty);
  const kept: JSONContent[] = [];
  content.forEach((part, i) => {
    const last = kept.at(-1);
    // An item starts with its line of text, also with an empty one.
    if (goes(part) || (isEmpty(part) && (i || !/Item$/.test(node.type!)))) return;
    // Two lists after each other are one, if that gives no item another number.
    const start = part.attrs?.start ?? 1;
    const goesOn = start === 1 || start === (last?.attrs?.start ?? 1) + (last?.content?.length ?? 0);
    if (/List$/.test(part.type!) && last?.type === part.type && goesOn)
      kept.splice(-1, 1, { ...last, content: [...last!.content!, ...part.content!] });
    else kept.push(part);
  });
  return [{ ...node, content: kept }];
}

/** An address that is its own link. Markdown makes one of every address in the text. */
const isOwn = ({ text }: JSONContent, { type, attrs }: { type: string; attrs?: Record<string, unknown> }) =>
  type === "link" && ["", "http://", "mailto:"].some((kind) => attrs!.href === kind + text);

/** For comparing. A space is the same bold or not, and an address is the same as its own link. */
function meaning(content: JSONContent): string {
  const plain = (node: JSONContent): JSONContent[] => {
    if (node.type === "codeBlock") return [node];
    if (node.text === undefined)
      return [{ ...node, ...(node.content && { content: node.content.flatMap(plain) }) }];
    const marks = node.marks?.filter((mark) => !isOwn(node, mark));
    if (isCode(marks)) return [{ ...node, marks }];
    return node.text
      .split(/(\s+)/)
      .filter(Boolean)
      .map((text) => (/\s/.test(text) ? { ...node, text: " ", marks: [] } : { ...node, text, marks }));
  };
  const joined = (node: JSONContent): unknown => [
    node.type,
    node.attrs,
    node.content?.reduce<unknown[]>((all, part) => {
      const [last, marks] = [all.at(-1) as unknown[], JSON.stringify(part.marks ?? [])];
      if (part.text !== undefined && last?.[0] === "text" && last[1] === marks) last[2] += part.text;
      else all.push(part.text === undefined ? joined(part) : ["text", marks, part.text]);
      return all;
    }, []),
  ];
  return JSON.stringify(joined(plain(schema.nodeFromJSON(content).toJSON())[0]));
}

/** All addresses that are their own link. A note may get more of them, and lose none. */
const ownLinks = (node: JSONContent): string[] => [
  ...(node.marks?.some((mark) => isOwn(node, mark)) ? [node.text!] : []),
  ...(node.content ?? []).flatMap(ownLinks),
];

// These stand for the signs while the note is written, so that nothing is put in front of them.
const SIGNS = "_&<>[]*~\\";
const PLACES = "\ue000\ue001\ue002\ue003\ue004\ue005\ue006\ue007\ue008";
const BACKSLASH = PLACES.at(-1)!;

const never = () => false;
/** Changes the words of the note that "choose" picks, but no code. */
function keepPlain(node: JSONContent, choose: (word: string) => boolean): JSONContent {
  if (node.type === "codeBlock" || isCode(node.marks)) return node;
  // An address stays one word, without a second copy of it in brackets.
  const own = choose !== never && node.marks?.find((mark) => isOwn(node, mark));
  if (own) return keepPlain({ ...node, marks: node.marks!.filter((mark) => mark !== own) }, () => true);
  const content = node.content?.map((child, i, all) => {
    const next = keepPlain(child, choose);
    if (isCode(next.marks)) return next;
    // A line of text that starts like a heading or a list must not become one.
    const first = node.type === "paragraph" && (i === 0 || all[i - 1].type === "hardBreak");
    if (next.text)
      next.text = next.text
        .split("\n")
        .map((line, k) =>
          k || first
            ? line
                .replace(/^(\s*)(?=(#{1,6}|[-+])(\s|$)|[-=]+\s*$)/, `$1${BACKSLASH}`)
                .replace(/^(\s*\d+)(?=[.)](\s|$))/, `$1${BACKSLASH}`)
            : line,
        )
        .join("\n");
    if (node.type === "heading" && i === all.length - 1 && next.text)
      next.text = next.text.replace(/(^|\s)(#+)$/, `$1${BACKSLASH}$2`);
    return next;
  });
  return {
    ...node,
    ...(node.text && {
      text: node.text.replace(/\S+/g, (word) =>
        choose(word) ? word.replace(/[_&<>[\]*~\\]/g, (sign) => PLACES[SIGNS.indexOf(sign)]) : word,
      ),
    }),
    ...(content && { content }),
  };
}

const paragraph = (text: string) => ({
  type: "doc",
  content: [{ type: "paragraph", content: [{ type: "text", text }] }],
});
const alone = new Map<string, boolean>();
const isName = (word: string) => /^[a-z0-9]\w*[a-z0-9]$/i.test(word);
/** Is the word still the same word when nothing is put in front of its signs? */
function harmless(word: string) {
  if (!/[_&<>[\]*~\\]/.test(word)) return true;
  let answer = alone.get(word);
  if (answer === undefined) {
    const text = `x ${word} x`;
    answer = !unknownParts(text).length && meaning(markdown.parse(text)) === meaning(paragraph(text));
    alone.set(word, answer);
  }
  return answer;
}

const joinLines = (node: JSONContent): JSONContent =>
  node.type === "codeBlock"
    ? node
    : {
        ...node,
        ...(node.text && { text: node.text.replace(/\s*\n\s*/g, " ") }),
        ...(node.content && { content: node.content.map(joinLines) }),
      };

/**
 * Writes the note as Markdown, and reads it again before it hands it over: "lost" names the part that would come back as
 * something else. Tiptap puts a backslash into every name with an underscore, so that a text search no longer finds
 * cargo\_copy. This writes such words as they are, wherever they are then still read the same way.
 */
export function write(content: JSONContent): { text: string } | { lost: string } {
  let reason = "";
  const attempt = (part: JSONContent) => {
    const [tidied] = tidy(part);
    const [wanted, links] = [meaning(tidied), ownLinks(tidied)];
    // The lines of the text stay as they were, if they can.
    for (const line of [tidied, joinLines(tidied)])
      for (const choose of [() => true, harmless, isName, never]) {
        const text = markdown
          .serialize(keepPlain(line, choose))
          .replace(/[\ue000-\ue008]/g, (place) => SIGNS[PLACES.indexOf(place)]);
        const [unknown] = unknownParts(text);
        if (choose === never) reason = unknown ?? "";
        if (unknown) continue;
        const [again] = tidy(markdown.parse(text));
        const kept = ownLinks(again);
        if (meaning(again) === wanted && links.every((link) => kept.includes(link))) return text;
      }
  };
  const text = attempt(content);
  if (text !== undefined) return { text: text.trim() && `${text.replace(/^\n+|\s+$/g, "")}\n` };
  const bad = content.content?.find((block) => attempt({ type: "doc", content: [block] }) === undefined);
  const node = schema.nodeFromJSON(bad ?? content);
  return { lost: start(node.textBetween(0, node.content.size, " ")) + (reason && `, because of ${reason}`) };
}
