// What TypeScript's own parser finds in JavaScript, TypeScript and React: one JSON row for each text, with null for each value
// in it. A file that it does not understand gives one row with null in place of the parts.
// node text_readers.cjs TYPESCRIPT FOLDER < a JSON list of files
const fs = require("node:fs");
const path = require("node:path");
const ts = require(path.resolve(process.argv[2]));
const kinds = { ".js": ts.ScriptKind.JSX, ".jsx": ts.ScriptKind.JSX, ".mjs": ts.ScriptKind.JSX, ".cjs": ts.ScriptKind.JSX, ".tsx": ts.ScriptKind.TSX };
const isPlus = (node) => ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken;
const isText = (node) => ts.isStringLiteralLike(node) || ts.isTemplateExpression(node) || node.kind === ts.SyntaxKind.TemplateLiteralType;
const isElement = (node) => ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node) || ts.isJsxFragment(node);

for (const file of JSON.parse(fs.readFileSync(0, "utf8"))) {
  const source = fs.readFileSync(path.join(process.argv[3], file), "utf8");
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, kinds[path.extname(file)] ?? ts.ScriptKind.TS);
  if (tree.parseDiagnostics.length) {
    console.log(JSON.stringify([file, 0, 0, null, false]));
    continue;
  }
  const line = (at) => ts.getLineAndCharacterOfPosition(tree, at).line + 1;
  const row = (start, end, parts, page = false) => console.log(JSON.stringify([file, line(start), line(Math.max(start, end - 1)), parts, page]));
  // "use strict" and its like, which only the language reads
  const directive = (node) => ts.isExpressionStatement(node.parent) && (ts.isSourceFile(node.parent.parent) || ts.isFunctionLike(node.parent.parent.parent))
    && node.parent.parent.statements.slice(0, node.parent.parent.statements.indexOf(node.parent)).every((before) => ts.isExpressionStatement(before) && ts.isStringLiteral(before.expression));
  // The parts of a text, and what stands in its values
  const partsOf = (top) => {
    const parts = [], values = [], chain = [top];
    while (chain.length) {
      let node = chain.pop();
      while (ts.isParenthesizedExpression(node)) node = node.expression;
      if (isPlus(node)) {
        chain.push(node.right, node.left);
      } else if (ts.isStringLiteralLike(node)) {
        parts.push(node.text);
      } else if (isText(node)) {
        parts.push(node.head.text);
        for (const span of node.templateSpans) {
          parts.push(null, span.literal.text);
          values.push(span.expression ?? span.type);
        }
      } else {
        parts.push(null);
        values.push(node);
      }
    }
    return [parts, values];
  };
  const visitPage = (children) => {
    let run = [], start = -1, end = -1;
    const flush = () => {
      if (start >= 0) row(start, end, run, true);
      [run, start, end] = [[], -1, -1];
    };
    const add = (part, from, to) => {
      run.push(part);
      if (start < 0) start = from;
      end = to;
    };
    for (const child of children) {
      if (ts.isJsxText(child)) {
        const text = child.text;
        if (text.trim()) add(text, child.pos + text.length - text.trimStart().length, child.pos + text.trimEnd().length);
        else if (!text.includes("\n")) run.push(text);
      } else if (ts.isJsxExpression(child)) {
        const inner = child.expression;
        if (inner && ts.isStringLiteralLike(inner)) {
          add(inner.text.replaceAll("&", "&amp;"), child.getStart(tree), child.end);
        } else if (inner) {
          add(null, child.getStart(tree), child.end);
          visit(inner);
        }
      } else {
        flush();
        visit(child);
      }
    }
    flush();
  };
  const visit = (node) => {
    const from = (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier;
    if (ts.isJsxAttribute(node) && node.initializer && ts.isStringLiteral(node.initializer)) {
      row(node.initializer.getStart(tree), node.initializer.end, [node.initializer.text], "attribute");
    } else if (ts.isTaggedTemplateExpression(node) && node.tag.getText(tree) === "String.raw") {
      const spans = node.template.templateSpans ?? [];
      row(node.template.getStart(tree), node.template.end, [(node.template.head ?? node.template).rawText, ...spans.flatMap((span) => [null, span.literal.rawText])]);
      spans.forEach((span) => visit(span.expression));
    } else if (isPlus(node) || isText(node)) {
      const [parts, values] = partsOf(node);
      if (!(ts.isStringLiteral(node) && directive(node))) row(node.getStart(tree), node.end, parts);
      values.forEach(visit);
    } else {
      if (isElement(node) && node.children) {
        ts.forEachChild(node, (child) => { if (!node.children.includes(child)) visit(child); });
        visitPage(node.children);
      } else {
        ts.forEachChild(node, (child) => { if (child !== from) visit(child); });
      }
    }
  };
  visit(tree);
}
