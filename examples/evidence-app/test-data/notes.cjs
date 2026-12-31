// Invented notes. In each, a person changes one word. "names" must still be found by a plain text search.
module.exports.notes = [
  {
    text: "# Finding\n\nThe copy in `cargo_copy_name` is too long [E1].\n\n## Next step\n\nCheck the caller.\n",
    change: ["caller", "loader"],
    names: ["cargo_copy_name", "[E1]"],
  },
  {
    text: "- one\n- two\n  - inside two\n  - still inside\n- three\n\n1. first\n2. second\n   1. deeper\n3. third\n",
    change: ["deeper", "lower"],
    names: [],
  },
  {
    text: "| Field | Size | Seen in |\n| :--- | ---: | :---: |\n| `len` | 4 | [E2] |\n| cargo_next | 8 | `ship_load` |\n",
    change: ["Seen", "Found"],
    names: ["cargo_next", "ship_load", "[E2]"],
  },
  {
    text: "Before the code.\n\n```c\nint cargo_len(struct cargo *c)\n{\n    return c->len & 0xff; /* a_b *not* bold [E9] */\n}\n```\n\nAfter it.\n",
    change: ["After", "Below"],
    names: ["cargo_len", "return c->len & 0xff; /* a_b *not* bold [E9] */"],
  },
  {
    text: "- [ ] read ship_unload again\n- [x] ask about `ship_load`\n  - [ ] and its caller\n",
    change: ["again", "twice"],
    names: ["ship_unload", "ship_load"],
  },
  {
    text: "A plain cargo_copy_name calls __builtin_memcpy and _start when x < 3 && y > 4, and p->len is not checked.\n",
    change: ["checked", "tested"],
    names: ["cargo_copy_name", "__builtin_memcpy", "_start", "x < 3 && y > 4", "p->len"],
  },
  {
    text: "Written as text: \\_\\_attribute\\_\\_ and 2 \\* 3 \\* 4, i++ and j++, main.rs and ~/spt.\n",
    change: ["Written", "Typed"],
    names: ["i++ and j++", "main.rs"],
  },
  {
    text: '**Bold with `cargo_id`**, *slanted*, ***both***, ~~gone~~ and a [link to cargo_page](https://example.test/a_b?c=1&d=2 "its title").\n',
    change: ["gone", "removed"],
    names: ["cargo_id", "cargo_page", "https://example.test/a_b?c=1&d=2"],
  },
  {
    text: "> Quoted from the log [E3][E4].\n>\n> - a list in it\n\n---\n\nOne line  \nand the next.\n\nSee <https://example.test/log>.\n",
    change: ["Quoted", "Copied"],
    names: ["[E3][E4]", "https://example.test/log"],
  },
  {
    text: "1. Build it\n   ```c\n   if (x)\n     y();\n   ```\n2. Run it\n\n````\n```\n````\n\n| a | b |\n| - | - |\n| one<br>two | 3 |\n",
    change: ["Run", "Start"],
    names: ["     y();", "one<br>two"],
  },
  {
    text: "1. **Bold** step with `make check`, see [E1]\n2. A [link](https://example.test/a_b) and [E2]\n\nOne line of\nthe note and\nmore.\n\nLast.\n",
    change: ["Last", "End"],
    names: ["1. **Bold** step with `make check`, see [E1]", "One line of\nthe note and\nmore."],
  },
  {
    text: "### ship_load() [E5]\n\nTables | bars, 50% done, `a | b`, umlauts äöü, 日本語 and 🚢.\n\n#### Sources\n\n- [E5] from ship_load.c, line 12\n- [E12] from the log\n",
    change: ["done", "ready"],
    names: ["ship_load() [E5]", "[E5] from ship_load.c", "[E12]", "日本語", "🚢"],
  },
];

// The editor would lose something of these, so the page must not open them.
module.exports.refused = [
  { name: "footnote", text: "The copy is too long[^1].\n\n[^1]: Seen in the log.\n" },
  { name: "footnote", text: "The copy is too long[^missing].\n" },
  { name: "picture", text: "# Finding\n\n![The stack](/stack.png)\n" },
  { name: "HTML", text: "Press <kbd>Ctrl</kbd> and look.\n" },
  { name: "HTML", text: "Hidden: <!-- check this --> nothing.\n" },
  { name: "HTML", text: "<details>\n<summary>Log</summary>\n\nlong\n\n</details>\n" },
  { name: "link address", text: 'Text\n\n[log]: http://example.test/log "the only copy"\n' },
  { name: "more cells", text: "| a | b |\n| - | - |\n| 1 | 2 | the third |\n" },
  { name: "a tab in the code", text: "1. Build\n   ```make\n   all:\n   \tgcc\n   ```\n" },
  { name: "front matter", text: "---\ntitle: x\n---\n\nText\n" },
  { name: "“**[E1]** is bold”", text: "First.\n\n**[E1]** is bold\n" },
];
