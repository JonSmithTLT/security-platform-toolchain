// The three pages in both browsers, under the policy of server.mjs. The answers are known before, and are read from what
// the browser drew. Build first, then: npx playwright test
const { test, expect } = require("@playwright/test");
const { readdirSync, readFileSync } = require("node:fs");
const { createServer, get } = require("node:http");
const { graphs, invented } = require("./test-data/graphs.cjs");
const { notes, refused } = require("./test-data/notes.cjs");

const site = "http://localhost:4173";
const code = readFileSync("test-data/sqlite-10000-lines.txt", "utf8").replace(/\n$/, "");
let seen;

// No page may ask another address, break the policy or report an error. Each test says so at its end.
test.beforeEach(async ({ page }) => {
  seen = { outside: [], arrived: [], policy: [], errors: [] };
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (/^https?:$/.test(url.protocol) && url.origin !== site) seen.outside.push(request.url());
  });
  page.on("console", (message) => message.type() === "error" && seen.errors.push(message.text()));
  page.on("pageerror", (error) => seen.errors.push(String(error)));
  await page.exposeFunction("policyBroken", (what) => seen.policy.push(what));
  await page.addInitScript(() =>
    document.addEventListener("securitypolicyviolation", (e) =>
      window.policyBroken(`${e.effectiveDirective} ${e.blockedURI}`),
    ),
  );
});
const clean = () => expect(seen).toEqual({ outside: [], arrived: [], policy: [], errors: [] });

// Another address, which counts what really arrives there.
let other, outside;
const served = {}; // What it answers. Asking for that does not count.
test.beforeAll(async () => {
  other = createServer((request, response) => {
    if (request.url in served)
      return response.writeHead(200, served[request.url].headers).end(served[request.url].body);
    seen.arrived.push(request.url);
    response.end();
  });
  await new Promise((done) => other.listen(0, "127.0.0.1", done));
  outside = `http://127.0.0.1:${other.address().port}`;
});
test.afterAll(() => other.close());

const answer = (page, path, reply) => page.route(`**/api/${path}`, (route) => route.fulfill(reply));

// ---- The policy

test("each answer has a strict policy with its own nonce, and this test notices what breaks it", async ({
  page,
  request,
}) => {
  const policies = [];
  for (let i = 0; i < 2; i++) {
    policies.push((await page.goto("/note")).headers()["content-security-policy"]);
    await expect(editor(page)).toBeVisible();
  }
  for (const policy of policies) {
    expect(policy).toContain("default-src 'none'");
    expect(policy).not.toContain("unsafe-");
  }
  const [one, two] = policies.map((policy) => /'nonce-([^']+)'/.exec(policy)[1]);
  expect(one).not.toBe(two);
  await expect(page.getByRole("textbox", { name: "Note" })).toBeVisible();
  await clean();

  await page.evaluate((address) => {
    document.head.append(Object.assign(document.createElement("style"), { textContent: "p { color: red }" }));
    new Image().src = `${address}/picture.png`;
  }, outside);
  await expect.poll(() => seen.policy.join()).toMatch(/style-src.*img-src http/);
  expect(seen.arrived).toEqual([]);
  await request.get(`${outside}/counted`);
  expect(seen.arrived).toEqual(["/counted"]);
});

test("a worker can't ask another address either, and one bad request doesn't stop the server", async ({
  page,
  request,
}) => {
  // A worker that asks another address, with the policy that the server sends with ELK's file, and without one.
  const file = readdirSync("dist/assets").find((name) => name.startsWith("elk-worker"));
  const policy = (await request.get(`/assets/${file}`)).headers()["content-security-policy"];
  const elsewhere = outside.replace("127.0.0.1", "localhost");
  const body = `fetch("${elsewhere}/worker").catch(() => {}).then(() => postMessage(0))`;
  const type = { "content-type": "text/javascript" };
  served["/page"] = { headers: { "content-type": "text/html" }, body: "" };
  served["/strict.js"] = { headers: { ...type, "content-security-policy": policy }, body };
  served["/open.js"] = { headers: type, body };
  await page.goto(`${outside}/page`);
  const run = (address) =>
    page.evaluate((url) => new Promise((done) => (new Worker(url).onmessage = () => done())), address);
  await run("/strict.js");
  expect(seen.arrived).not.toContain("/worker");
  await run("/open.js");
  expect(seen.arrived).toContain("/worker");

  for (const data of ["abc", "null", "{}", '{"text": 5}'])
    expect(
      (await request.put("/api/note", { data, headers: { "content-type": "text/plain" } })).status(),
    ).toBe(400);
  const status = (path) =>
    new Promise((done) => get({ port: 4173, path }, (answer) => done(answer.resume().statusCode)));
  expect(await status("//")).toBe(200);
  expect(await status("/../../server.mjs")).toBe(404);
  expect(await status("/assets/none.js")).toBe(404);
});

// ---- The graph

/** What is on the screen: each box, group and field as a rectangle, and each line as its corners. */
const drawn = (page) =>
  page.evaluate(() => {
    const place = (el) => {
      const { x, y, width: w, height: h } = el.getBoundingClientRect();
      return { x, y, w, h };
    };
    const all = (selector) =>
      Object.fromEntries([...document.querySelectorAll(selector)].map((el) => [el.dataset.id, place(el)]));
    const lines = {};
    for (const el of document.querySelectorAll(".react-flow__edge")) {
      const path = el.querySelector(".react-flow__edge-path");
      const d = path.getAttribute("d");
      if (!/^M[-\d.,]+(L[-\d.,]+)+$/.test(d)) throw new Error(`Not a line with corners: ${d}`);
      const to = path.getScreenCTM();
      lines[el.dataset.id] = d
        .slice(1)
        .split("L")
        .map((pair) => new DOMPoint(...pair.split(",").map(Number)).matrixTransform(to))
        .map(({ x, y }) => ({ x, y }));
    }
    const fields = {};
    for (const el of document.querySelectorAll("[data-field]"))
      fields[`${el.closest(".react-flow__node").dataset.id}.${el.dataset.field}`] = place(el);
    const groups = {}; // By the name that a person reads.
    for (const el of document.querySelectorAll(".react-flow__node-group")) groups[el.textContent] = place(el);
    return { boxes: all(".react-flow__node-box"), groups, fields, lines };
  });

const SLACK = 1; // pixels, for rounding
/** Does the line from a to b touch the inside of the box? */
function crosses(a, b, { x, y, w, h }) {
  let [enter, leave] = [0, 1];
  const [dx, dy] = [b.x - a.x, b.y - a.y];
  for (const [p, q] of [
    [-dx, a.x - x - SLACK],
    [dx, x + w - SLACK - a.x],
    [-dy, a.y - y - SLACK],
    [dy, y + h - SLACK - a.y],
  ]) {
    if (p === 0 && q < 0) return false;
    if (p < 0) enter = Math.max(enter, q / p);
    if (p > 0) leave = Math.min(leave, q / p);
  }
  return enter < leave;
}
const near = (point, { x, y, w, h }) =>
  point.x > x - 3 && point.x < x + w + 3 && point.y > y - 3 && point.y < y + h + 3;
const overlap = (a, b) =>
  a.x < b.x + b.w - SLACK && b.x < a.x + a.w - SLACK && a.y < b.y + b.h - SLACK && b.y < a.y + a.h - SLACK;
const pairs = (all) => all.flatMap((a, i) => all.slice(i + 1).map((b) => [a, b]));

function faults(graph, { boxes, groups, fields, lines }) {
  const found = [];
  graph.lines.forEach(({ from, to, field }, i) => {
    const points = lines[i];
    if (!points) return found.push(`line ${i} is missing`);
    if (!near(points[0], boxes[from])) found.push(`line ${i} does not start at ${from}`);
    const end = field ? fields[`${to}.${field}`] : boxes[to];
    if (!near(points.at(-1), end)) found.push(`line ${i} does not end at ${to} ${field ?? ""}`);
    for (const [id, box] of Object.entries(boxes))
      if (id !== from && id !== to && points.slice(1).some((point, k) => crosses(points[k], point, box)))
        found.push(`line ${i} goes through ${id}`);
  });
  for (const [[a, one], [b, two]] of pairs(Object.entries(boxes)))
    if (overlap(one, two)) found.push(`${a} is on ${b}`);
  for (const [[a, one], [b, two]] of pairs(Object.entries(groups)))
    if (overlap(one, two)) found.push(`${a} is on ${b}`);
  for (const { id, group } of graph.boxes) {
    const [box, frame] = [boxes[id], groups[group]];
    if (!box) found.push(`${id} is missing`);
    else if (group && !(near(box, frame) && near({ x: box.x + box.w, y: box.y + box.h }, frame)))
      found.push(`${id} is not in ${group}`);
  }
  return found;
}

/** Looks at the middle of each part of a line in the window. "hidden" has the lines that a box or a group covers there. */
const looked = (page, lines) =>
  page.evaluate((all) => {
    // Without this, the browser leaves out what does not react to the mouse.
    for (const el of document.querySelectorAll(".react-flow__node, .react-flow__edge-path"))
      el.style.pointerEvents = "all";
    const frame = document.querySelector(".react-flow").getBoundingClientRect();
    const result = { seen: 0, hidden: [] };
    for (const [id, points] of Object.entries(all))
      points.slice(1).forEach((b, i) => {
        const a = points[i];
        const [x, y] = [(a.x + b.x) / 2, (a.y + b.y) / 2];
        const inside = x > frame.left && x < frame.right && y > frame.top && y < frame.bottom;
        if (!inside || Math.hypot(a.x - b.x, a.y - b.y) < 8) return;
        const stack = document.elementsFromPoint(x, y);
        const first = (selector) => stack.findIndex((el) => el.closest(selector));
        const [line, cover] = [first(`.react-flow__edge[data-id="${id}"]`), first(".react-flow__node")];
        if (line < 0 || (cover >= 0 && cover < line)) result.hidden.push(id);
        else result.seen++;
      });
    return result;
  }, lines);

const openGraph = async (page, graph) => {
  await answer(page, "graph", { json: graph });
  await page.goto("/graph");
};
/** Gives the page another graph. It asks for it when the network is back. */
const replaceGraph = async (page, graph) => {
  await answer(page, "graph", { json: graph });
  await page.evaluate(() => ["offline", "online"].forEach((name) => dispatchEvent(new Event(name))));
};
const placed = ({ boxes, lines }) => `${boxes.length} boxes, ${lines.length} lines`;

for (const [name, graph] of Object.entries(graphs))
  test(`graph: ${name}`, async ({ page }) => {
    await openGraph(page, graph);
    await expect(page.getByRole("status")).toHaveText(placed(graph), { timeout: 20_000 });
    await expect(page.locator(".react-flow__edge")).toHaveCount(graph.lines.length);
    const picture = await drawn(page);
    expect(Object.keys(picture.boxes)).toHaveLength(graph.boxes.length);
    expect(faults(graph, picture)).toEqual([]);

    // The check itself notices lines without their corners.
    const straight = Object.fromEntries(
      Object.entries(picture.lines).map(([id, all]) => [id, [all[0], all.at(-1)]]),
    );
    expect(
      faults(graph, { ...picture, lines: straight }).filter((fault) => fault.includes("through")),
    ).not.toEqual([]);

    const { seen: visible, hidden } = await looked(page, picture.lines);
    expect(hidden).toEqual([]);
    expect(visible).toBeGreaterThan(20);

    // It starts at a size that can be read, and can show everything.
    const text = page.locator(".react-flow__node-box").first();
    expect((await text.boundingBox()).height).toBeGreaterThan(24);
    await page.getByRole("button", { name: "Fit View" }).click();
    const frame = await page.locator(".react-flow").boundingBox();
    await expect
      .poll(async () => {
        const { boxes } = await drawn(page);
        return Object.values(boxes).filter(
          ({ x, y, w, h }) =>
            x < frame.x || y < frame.y || x + w > frame.x + frame.width || y + h > frame.y + frame.height,
        ).length;
      })
      .toBe(0);
    await clean();
  });

/** Clicks until the graph is there. Gives the slowest answer to a click and the longest pause of the page, in ms. */
async function clickDuringLayout(page, graph) {
  await page.addInitScript(() => {
    const times = { layout: { clicks: 0, click: 0, pause: 0 }, drawing: { clicks: 0, click: 0, pause: 0 } };
    window.times = times;
    // The layout runs from the question to the worker until its last answer. What comes after it is the drawing.
    let [asked, answered] = [Infinity, Infinity];
    window.Worker = class extends window.Worker {
      constructor(url) {
        super(url);
        for (const part of Object.values(times)) Object.assign(part, { clicks: 0, click: 0, pause: 0 });
        [asked, answered] = [performance.now(), Infinity];
        // The first answer is only that ELK is ready.
        this.addEventListener("message", (e) => e.data.data && (answered = performance.now()));
      }
    };
    /** Adds the time from one moment to another to the part that it belongs to. */
    const add = (what, from, to) => {
      if (to < asked) return;
      const middle = Math.min(Math.max(from, answered), to);
      times.layout[what] = Math.max(times.layout[what], middle - Math.max(from, asked));
      if (middle < to) times.drawing[what] = Math.max(times.drawing[what], to - middle);
    };
    // Also from the press alone: a click has the time of its end, which can come after the page stood still.
    for (const name of ["mousedown", "click"])
      addEventListener(
        name,
        (e) => {
          if (performance.now() < asked) return;
          if (name === "click") times[performance.now() < answered ? "layout" : "drawing"].clicks++;
          requestAnimationFrame(() => setTimeout(() => add("click", e.timeStamp, performance.now())));
        },
        true,
      );
    const channel = new MessageChannel();
    let last = performance.now();
    channel.port1.onmessage = () => {
      const time = performance.now();
      add("pause", last, time);
      last = time;
      setTimeout(() => channel.port2.postMessage(0), 4);
    };
    channel.port2.postMessage(0);
  });
  // A small graph is there first. Chromium drops the clicks on a page that it has not drawn yet.
  const small = invented(5, 4);
  await openGraph(page, small);
  await expect(page.getByRole("status")).toHaveText(placed(small));
  const { x, y } = await page.getByRole("button", { name: "What the lines mean" }).boundingBox();
  // The clicks do not wait for each other. Otherwise there would be none while the page stands still.
  await page.mouse.move(x + 8, y + 8);
  const clicks = [];
  const timer = setInterval(() => clicks.push(page.mouse.down(), page.mouse.up()), 50);
  try {
    await replaceGraph(page, graph);
    await expect(page.getByRole("status")).toHaveText(placed(graph), { timeout: 25_000 });
  } finally {
    clearInterval(timer);
    await Promise.all(clicks);
  }
  await page.waitForTimeout(500);
  return page.evaluate(() => window.times);
}

test("the page answers clicks while 200 boxes are placed", async ({ page }, info) => {
  const times = await clickDuringLayout(page, graphs["200 boxes and 400 lines"]);
  console.log(`${info.project.name}, ELK in a worker: ${JSON.stringify(times)}`);
  expect(times.layout.clicks).toBeGreaterThan(3);
  expect(times.layout.click).toBeLessThan(200);
  expect(times.layout.pause).toBeLessThan(200);
  await clean();
});

test("that check notices a layout inside the page", async ({ page }, info) => {
  // ELK's file also runs without a worker. This puts it into the page, in place of the worker.
  await page.addInitScript(() => {
    window.Worker = class {
      constructor(url) {
        this.listeners = [];
        window.exports ??= {};
        window.module ??= { exports: window.exports };
        window.loaded ??= new Promise((done) => {
          const script = Object.assign(document.createElement("script"), { src: url, onload: done });
          document.head.append(script);
        });
        this.ready = window.loaded.then(() => {
          this.inner = new window.module.exports.Worker();
          this.inner.onmessage = (e) => {
            this.listeners.forEach((listener) => listener(e));
            this.onmessage(e);
          };
        });
      }
      postMessage = (message) => this.ready.then(() => this.inner.postMessage(message));
      addEventListener(name, listener) {
        if (name === "message") this.listeners.push(listener);
      }
      terminate() {}
    };
  });
  const times = await clickDuringLayout(page, graphs["200 boxes and 400 lines"]);
  console.log(`${info.project.name}, ELK in the page: ${JSON.stringify(times)}`);
  expect(times.layout.click).toBeGreaterThan(200);
  expect(times.layout.pause).toBeGreaterThan(200);
});

test("the page says when the layout can't start, takes too long or is stopped", async ({ page }) => {
  const small = invented(5, 5);
  await page.route("**/elk-worker*", (route) => route.abort());
  await openGraph(page, small);
  await expect(page.getByRole("alert")).toContainText("could not start");
  await page.unroute("**/elk-worker*");

  // A worker that never answers.
  await page.route("**/elk-worker*", (route) => route.fulfill({ contentType: "text/javascript", body: "" }));
  await page.clock.install();
  await page.reload();
  await expect(page.getByRole("status")).toContainText("Placing");
  await page.clock.fastForward(31_000);
  await expect(page.getByRole("alert")).toContainText("took longer than 30 seconds");

  await page.reload();
  await page.getByRole("button", { name: "Stop" }).click();
  await expect(page.getByRole("alert")).toContainText("stopped");
  await page.unroute("**/elk-worker*");
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("status")).toHaveText(placed(small));
});

test("the page says when a graph is larger than what was tested", async ({ page }) => {
  const large = invented(201, 210);
  await openGraph(page, large);
  await expect(page.getByRole("alert")).toContainText(
    "201 boxes and 210 lines. Up to 200 boxes and 400 lines are tested",
  );
  await expect(page.locator(".react-flow__node")).toHaveCount(0);
  await page.getByRole("button", { name: "Draw it anyway" }).click();
  await expect(page.getByRole("status")).toHaveText(placed(large), { timeout: 20_000 });
  await clean();
});

test("another graph takes the place of the one that is shown", async ({ page }) => {
  const [one, two] = [invented(5, 4), invented(9, 12)];
  const unknown = { boxes: one.boxes, lines: [{ from: one.boxes[0].id, to: "nowhere" }] };
  await openGraph(page, one);
  const status = page.getByRole("status");
  await expect(status).toHaveText(placed(one));
  await replaceGraph(page, two);
  await expect(status).toHaveText(placed(two));
  await expect.poll(async () => faults(two, await drawn(page))).toEqual([]);
  await replaceGraph(page, unknown);
  await expect(page.getByRole("alert")).toContainText('has no box "nowhere"');
  await expect(page.locator(".react-flow__node")).toHaveCount(0);
  await replaceGraph(page, one);
  await expect(status).toHaveText(placed(one));
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect.poll(async () => faults(one, await drawn(page))).toEqual([]);
  await clean();
});

// ---- The code

test("a line of 10,000 is shown and marked, and a word is found", async ({ page }) => {
  const lines = code.split("\n");
  expect(lines).toHaveLength(10_000);
  await answer(page, "code", { json: { name: "part.c", text: code } });
  await page.goto("/code?line=5000");
  const marked = page.locator(".cm-line.marked");
  await expect(marked).toHaveText(lines[4999]);
  await expect(marked).toBeInViewport();
  await expect(marked).toHaveCSS("background-color", "rgb(255, 236, 158)");
  const number = page.locator(".cm-lineNumbers .cm-gutterElement").getByText("5000", { exact: true });
  // CodeMirror can still be drawing, and then takes the number away for a moment.
  await expect(async () => {
    const [left, right] = [await number.boundingBox(), await marked.boundingBox()];
    expect(Math.abs(left.y - right.y)).toBeLessThan(3);
    expect(left.x + left.width).toBeLessThanOrEqual(right.x + 1);
  }).toPass();
  // Colors: a keyword and a comment do not look like the rest.
  await expect
    .poll(() =>
      page
        .locator(".cm-line span")
        .evaluateAll((all) => new Set(all.map((el) => getComputedStyle(el).color)).size),
    )
    .toBeGreaterThan(2);

  const word = "sqlite3VdbeMemSetZeroBlob";
  const where = lines.findIndex((line) => line.includes(word));
  expect(where).toBeGreaterThan(0);
  await page.getByRole("button", { name: "Find" }).click();
  await page.keyboard.type(word);
  await page.getByRole("button", { name: "all" }).waitFor();
  await page.keyboard.press("Enter");
  const found = page.locator(".cm-searchMatch-selected");
  await expect(found).toHaveText(word);
  await expect(found).toBeInViewport();
  await clean();
});

// [the name of the file, its text, a piece of it, the color of that piece in code.ts]
const [comment, number, word] = ["rgb(102, 102, 102)", "rgb(11, 87, 164)", "rgb(138, 28, 156)"];
const files = [
  ["cargo.c", "int load; /* note */", "/* note */", comment],
  ["hold.cpp", "class Hold {}; // note", "// note", comment],
  ["src/tools/tool.py", "load = 1  # note", "# note", comment],
  ["crate.json", '{ "load": 12 }', "12", number],
  ["page.ts", "let load = 1; // note", "// note", comment],
  ["page.html", "<p>load</p><!-- note -->", "<!-- note -->", comment],
  ["page.css", "p { top: 0 } /* note */", "/* note */", comment],
  ["build.yaml", "load: 1 # note", "# note", comment],
  ["build.sh", "load=1 # note", "# note", comment],
  ["ports.sql", "select load -- note", "select", word],
  ["hold.rs", "let load = 1; // note", "// note", comment],
  ["hold.go", "var load = 1 // note", "// note", comment],
  ["Hold.java", "class Hold {} // note", "// note", comment],
  ["docker/Dockerfile", "FROM base # note", "FROM", word],
  ["CMakeLists.txt", "project(load) # note", "# note", comment],
  ["Cargo.toml", "load = 1 # note", "# note", comment],
];

test("a file gets the colors of the language that its name says", async ({ page }) => {
  const colors = (text) =>
    page
      .locator(".cm-line span")
      .filter({ hasText: text })
      .evaluateAll((all) => all.map((one) => `${one.textContent} ${getComputedStyle(one).color}`));
  for (const [name, text, piece, color] of files) {
    await answer(page, "code", { json: { name, text } });
    await page.goto("/code");
    await expect.poll(() => colors(piece), name).toEqual([`${piece} ${color}`]);
    await page.unroute("**/api/code");
  }
  // The comparison colors both sides.
  const [name, text, piece, color] = files[0];
  await answer(page, "code", { json: { name, text, before: text } });
  await page.goto("/compare");
  await expect.poll(() => colors(piece)).toEqual([`${piece} ${color}`, `${piece} ${color}`]);
  // A name without a language leaves the text as it is, and readable.
  await page.unroute("**/api/code");
  await answer(page, "code", { json: { name: "note.unknown", text } });
  await page.goto("/code");
  await expect(page.locator(".cm-line")).toHaveText([text]);
  await page.waitForLoadState("networkidle");
  expect(await colors(piece)).toEqual([]);
  await clean();
});

test("the comparison marks exactly the planted lines", async ({ page }) => {
  const before = code.split("\n");
  const after = [...before];
  const [expectOld, expectNew] = [[], []];
  // From the end, so that the earlier numbers stay right.
  for (const line of [9500, 8200, 6100, 4700, 2600, 900, 40]) {
    expectOld.unshift(before[line]);
    after[line] = `  planted_${line} = ${line * 31}; /* changed */`;
    expectNew.unshift(after[line]);
  }
  after.splice(7000, 0, "  added_first = 1;", "  added_second = 2;");
  expectNew.splice(5, 0, "  added_first = 1;", "  added_second = 2;");
  const removed = before.findIndex(
    (line, i) => i > 3000 && /\w{12}/.test(line) && line !== before[i + 1] && line !== before[i - 1],
  );
  expect(removed).toBeLessThan(4000);
  after.splice(removed, 1);
  expectOld.splice(3, 0, before[removed]);
  expect(new Set(expectOld).size).toBe(8);

  await answer(page, "code", { json: { name: "part.c", text: after.join("\n"), before: before.join("\n") } });
  await page.goto("/compare");
  await expect(page.getByRole("status")).toHaveText("9 changes");
  // Scroll through everything that is not folded away, and collect what is marked on each side.
  const marks = [new Map(), new Map()];
  const scroller = page.locator(".cm-mergeView");
  for (let top = 0; ; top += 300) {
    const end = await scroller.evaluate((el, to) => {
      el.scrollTop = to;
      return el.scrollTop + el.clientHeight >= el.scrollHeight - 1;
    }, top);
    await page.waitForTimeout(100);
    for (const [i, side] of marks.entries())
      for (const text of await page.locator(".cm-editor").nth(i).locator(".cm-changedLine").allTextContents())
        side.set(text);
    if (end) break;
  }
  expect([...marks[0].keys()].sort()).toEqual(expectOld.sort());
  expect([...marks[1].keys()].sort()).toEqual(expectNew.sort());
  const line = page.locator(".cm-changedLine").first();
  await expect(line).not.toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
  const [left, right] = [page.locator(".cm-editor").nth(0), page.locator(".cm-editor").nth(1)];
  expect((await right.boundingBox()).x).toBeGreaterThan((await left.boundingBox()).x + 400);
  await clean();
});

test("the comparison says what lines alone do not show, and marks no unchanged line at the end", async ({
  page,
}) => {
  await answer(page, "code", { json: { name: "a.c", before: "one\r\nsame", text: "one\nsame\nadded\n" } });
  await page.goto("/compare");
  await expect(page.getByRole("status")).toHaveText(
    "1 change. The first has Windows line breaks, the second has Unix line breaks. " +
      "The first has no line break at its end, the second has a line break at its end",
  );
  await expect(page.locator(".cm-changedLine")).toHaveText(["added"]);
  await clean();
});

// ---- The note

/** The meaning of a Markdown text, as another reader than the editor's own sees it. */
async function meaning(text) {
  const [{ unified }, { default: parse }, { default: gfm }] = await Promise.all([
    import("unified"),
    import("remark-parse"),
    import("remark-gfm"),
  ]);
  const plain = ({ type, children, position: _, spread: __, ...rest }) => ({
    type,
    ...rest,
    ...(children && { children: children.map(plain) }),
  });
  return plain(unified().use(parse).use(gfm).parse(text));
}

const editor = (page) => page.getByRole("textbox", { name: "Note" });
async function openNote(page, text) {
  const saved = [];
  await page.route("**/api/note", (route) => {
    if (route.request().method() !== "PUT") return route.fulfill({ json: { text } });
    saved.push(route.request().postDataJSON().text);
    return route.fulfill({ status: 204 });
  });
  await page.goto("/note");
  return saved;
}
async function save(page, saved) {
  const count = saved.length;
  await page.getByRole("button", { name: "Save" }).click();
  await expect.poll(() => saved.length).toBe(count + 1);
  expect(saved.at(-1)).toMatch(/\S\n$|^$/); // A file ends with a line break.
  return saved.at(-1).trimEnd();
}
/** Selects a word as a person does with a double click, or only the place before or after a source mark. */
async function select(page, word, side) {
  await editor(page).evaluate(
    async (root, [wanted, where]) => {
      const range = document.createRange();
      if (where)
        range[where === "after" ? "setStartAfter" : "setStartBefore"](
          root.querySelector(`[data-source=${wanted}]`),
        );
      else {
        const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        let at = -1;
        while (at < 0 && walk.nextNode())
          // The hidden label of a task box repeats its text.
          if (!walk.currentNode.parentElement.closest("[contenteditable=false]"))
            at = walk.currentNode.data.indexOf(wanted);
        if (at < 0) throw new Error(`${wanted} is not in the note`);
        range.setStart(walk.currentNode, at);
        range.setEnd(walk.currentNode, at + wanted.length);
      }
      const { view } = root.editor;
      const [from, to] = [
        [range.startContainer, range.startOffset],
        [range.endContainer, range.endOffset],
      ].map((place) => view.posAtDOM(...place, 1));
      root.focus();
      // The editor hears of it a moment later. Just after the focus, it can put its own selection back instead.
      while (view.state.selection.anchor !== from || view.state.selection.head !== to) {
        getSelection().removeAllRanges();
        getSelection().addRange(range);
        await new Promise((done) => setTimeout(done, 50));
      }
    },
    [word, side],
  );
}

for (const [i, { text, change, names }] of notes.entries())
  test(`note ${i + 1} keeps its meaning after one changed word`, async ({ page }) => {
    const saved = await openNote(page, text);
    await expect(editor(page)).toBeVisible();
    await select(page, change[0]);
    await page.keyboard.type(change[1]);
    const result = await save(page, saved);
    expect(await meaning(result)).toEqual(await meaning(text.replace(...change)));
    for (const name of names) expect(result).toContain(name);
    // Opened again, it is the same text.
    const again = await openNote(page, result);
    expect(await save(page, again)).toBe(result);
    await clean();
  });

test("a source mark goes as a whole or not at all", async ({ page }) => {
  const saved = await openNote(page, "The copy is too long [E1] here.\n");
  const mark = editor(page).locator("[data-source=E1]");
  const whole = (text) => expect((text.match(/\[?E1\]?|\[\]/g) ?? []).join()).toMatch(/^(\[E1\])?$/);
  for (const [side, ...keys] of [
    ["after", "Backspace"],
    ["before", "Delete"],
    ["after", "Shift+ArrowLeft", "Delete"],
    ["before", "Shift+ArrowRight", "x"],
  ]) {
    await expect(mark).toHaveText("E1");
    await select(page, "E1", side);
    for (const key of keys) await page.keyboard.press(key);
    await expect(mark).toHaveCount(0);
    whole(await save(page, saved));
    await page.keyboard.press("Control+z");
    if (!(await mark.count())) await editor(page).press("Control+z");
    expect(await save(page, saved)).toBe("The copy is too long [E1] here.");
  }
  // The arrow keys step over it: what is typed beside it does not split it.
  await select(page, "E1", "after");
  await page.keyboard.press("ArrowLeft");
  await page.keyboard.type("now ");
  expect(await save(page, saved)).toContain("[E1]");
  await clean();
});

for (const { name, text } of refused)
  test(`a note is refused by name: ${JSON.stringify(text.slice(0, 30))}`, async ({ page }) => {
    const saved = await openNote(page, text);
    await expect(page.getByRole("alert")).toContainText(name);
    await expect(page.getByRole("region", { name: "The note as it is" })).toHaveText(text.trimEnd());
    await expect(editor(page)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Save" })).toHaveCount(0);
    expect(saved).toEqual([]);
    await clean();
  });

// What a person types, and what is saved. Opened again, it must be the same note.
for (const [name, keys, result] of [
  ["a C++ type", ["Uses std::vector<int> here"], "Uses std::vector&lt;int&gt; here"],
  ["an address", ["See http://example.test/c_d"], "See http://example.test/c_d"],
  ["C in a sentence", ["buf[i] = *p in cargo_copy"], "buf[i] = *p in cargo_copy"],
  ["a source", ["Too long [E7] here"], "Too long [E7] here"],
  ["two breaks", ["one", "Shift+Enter", "Shift+Enter", "two"], "one\n\ntwo"],
  ["a numbered list", ["1. a **b** `c_d` [E7]"], undefined],
  ["a rule that isn't one", ["1) x", "Enter", "a", "Enter", "---"], undefined],
])
  test(`typed text comes back: ${name}`, async ({ page }) => {
    const saved = await openNote(page, "Start\n");
    await select(page, "Start");
    for (const key of keys)
      await (key.endsWith("Enter") ? page.keyboard.press(key) : page.keyboard.type(key, { delay: 5 }));
    const text = await save(page, saved);
    if (result) expect(text).toBe(result);
    if (name === "a numbered list") expect(text).toBe("1. a **b** `c_d` [E7]");
    if (text.includes("[E7]")) await expect(editor(page).locator("[data-source=E7]")).toHaveCount(1);
    const seenBefore = await editor(page).innerText();
    const again = await openNote(page, text);
    await expect(editor(page)).toBeVisible();
    expect((await editor(page).innerText()).trim()).toBe(seenBefore.trim());
    expect(await save(page, again)).toBe(text);
    await clean();
  });

test("Enter in a table makes a new line in the same cell", async ({ page }) => {
  const saved = await openNote(page, "| a |\n| - |\n| one |\n");
  await editor(page).locator("td").click();
  await page.keyboard.press("End");
  await page.keyboard.press("Enter");
  await page.keyboard.type("two");
  const text = await save(page, saved);
  expect(text).toContain("| one<br>two |");
  await openNote(page, text);
  await expect(editor(page).locator("td")).toHaveText(/one.*two/);
  await clean();
});

test("lines pasted into a cell stay in that cell", async ({ page }) => {
  const saved = await openNote(page, "| a | b |\n| - | - |\n| one | two |\n");
  await editor(page).locator("td").first().click();
  await page.keyboard.press("End");
  await page.evaluate(() =>
    addEventListener(
      "copy",
      (e) => {
        e.stopImmediatePropagation();
        e.preventDefault();
        e.clipboardData.setData("text/plain", " x\n\nsee [E8] y\nz");
      },
      { capture: true, once: true },
    ),
  );
  await page.keyboard.press("Shift+ArrowLeft"); // Something to copy, which the pasted text then takes the place of.
  await page.keyboard.press("Control+c");
  await page.keyboard.press("Control+v");
  const text = await save(page, saved);
  await expect(editor(page).locator("td [data-source=E8]")).toHaveCount(1);
  expect(text).toMatch(/^\| on ?x<br>(<br>)?see \[E8\] y<br>z +\| two +\|$/m);
  await clean();
});

test("a table from a spreadsheet goes into the note, and its cells into cells", async ({ page }) => {
  const copy = (html) =>
    page.evaluate(
      (data) =>
        addEventListener(
          "copy",
          (e) => {
            e.stopImmediatePropagation();
            e.preventDefault();
            e.clipboardData.setData("text/html", data);
          },
          { capture: true, once: true },
        ),
      html,
    );
  const table =
    "<html><head></head><body><!--StartFragment--><table><col width=64><col width=80>" +
    "<tr><td>n1</td><td>n2</td></tr><tr><td>n3</td><td>n4</td></tr></table><!--EndFragment--></body></html>";
  const saved = await openNote(page, "Start\n");
  await select(page, "Start");
  await copy(table);
  await page.keyboard.press("Control+c");
  await page.keyboard.press("Control+v");
  expect((await save(page, saved)).replace(/ +/g, " ").trim()).toBe(
    "| n1 | n2 |\n| --- | --- |\n| n3 | n4 |",
  );

  const again = await openNote(page, "| a | b |\n| - | - |\n| one | two |\n| c | d |\n");
  await editor(page).locator("td").first().dblclick();
  await copy(table);
  await page.keyboard.press("Control+c");
  await page.keyboard.press("Control+v");
  expect((await save(page, again)).replace(/ +/g, " ").trim()).toBe(
    "| a | b |\n| --- | --- |\n| n1 | n2 |\n| n3 | n4 |",
  );

  // Merged cells have no form in Markdown. The page says so, also for a row that has no cell of its own.
  for (const rows of [
    "<tr><td rowspan=2>m1</td></tr><tr></tr>",
    "<tr><td colspan=2>m1</td></tr><tr><td>m2</td><td>m3</td></tr>",
  ]) {
    const none = await openNote(page, "Start\n");
    await select(page, "Start");
    await copy(`<table>${rows}</table>`);
    await page.keyboard.press("Control+c");
    await page.keyboard.press("Control+v");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("status")).toContainText(
      "Not saved. Markdown has no form for this part: “m1",
    );
    expect(none).toEqual([]);
  }

  // What is not one plain table stays whole, as lines in the cell.
  for (const [html, whole] of [
    [
      "<table><tr><td>c1</td></tr></table><p>between</p><table><tr><td>c2</td></tr></table>",
      "c1<br>between<br>c2",
    ],
    ["<table><tr><td><ul><li>x1</li><li>x2</li></ul></td><td>x3</td></tr></table>", "x1<br>x2<br>x3"],
  ]) {
    const next = await openNote(page, "| a | b |\n| - | - |\n| one | two |\n");
    await editor(page).locator("td").first().dblclick();
    await copy(html);
    await page.keyboard.press("Control+c");
    await page.keyboard.press("Control+v");
    expect((await save(page, next)).replace(/ +/g, " ")).toContain(`\n| ${whole} | two |`);
  }
});

test("two numbered lists that meet keep their numbers", async ({ page }) => {
  const meet = async (first) => {
    const saved = await openNote(page, `1. a\n2. b\n\nX\n\n${first}. c\n`);
    await select(page, "X");
    for (let i = 0; i < 2; i++) await page.keyboard.press("Backspace");
    return saved;
  };
  expect(await save(page, await meet(3))).toBe("1. a\n2. b\n3. c");
  const saved = await meet(10);
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status")).toContainText("Not saved. Markdown has no form for this part");
  expect(saved).toEqual([]);
  await clean();
});

test("the page says Saved only when all of it is, and asks before it loses text", async ({ page }) => {
  let reply;
  const saved = [];
  await page.route("**/api/note", async (route) => {
    if (route.request().method() !== "PUT") return route.fulfill({ json: { text: "Start\n" } });
    saved.push(route.request().postDataJSON().text);
    await new Promise((done) => (reply = done));
    return route.fulfill({ status: 204 });
  });
  await page.goto("/note");
  await select(page, "Start");
  await page.keyboard.press("End");
  await page.keyboard.type(" one");
  const [button, status] = [page.getByRole("button", { name: "Save" }), page.getByRole("status")];
  await button.click();
  await expect(status).toHaveText("Saving");
  await editor(page).click();
  await page.keyboard.press("End");
  await page.keyboard.type(" two");
  reply();
  await expect(button).toBeEnabled();
  await expect(status).toHaveText("Not saved yet");

  const asked = [];
  let answerIs = false;
  page.on("dialog", (dialog) => {
    asked.push(dialog.message());
    return answerIs ? dialog.accept() : dialog.dismiss();
  });
  const code = page.getByRole("link", { name: "Code", exact: true });
  await code.click();
  await expect(editor(page)).toContainText("Start one two");
  await button.click();
  await expect.poll(() => saved.length).toBe(2);
  reply();
  await expect(status).toHaveText("Saved");
  expect(saved).toEqual(["Start one\n", "Start one two\n"]);
  await page.keyboard.press("Tab");
  await code.click();
  await expect(page.locator(".cm-line.marked")).toBeVisible();
  expect(asked).toHaveLength(1);

  await page.getByRole("link", { name: "Note" }).click();
  await select(page, "Start");
  await page.keyboard.type("Lost");
  answerIs = true;
  await code.click();
  await expect(page.locator(".cm-line.marked")).toBeVisible();
  expect(asked).toHaveLength(2);
  await clean();
});

test("a pasted picture from outside is neither loaded nor kept", async ({ page }) => {
  const saved = await openNote(page, "Start\n");
  await select(page, "Start");
  await page.keyboard.press("End");
  // Copied from another page, and pasted with the keys.
  await page.evaluate(
    (address) =>
      addEventListener(
        "copy",
        (e) => {
          e.stopImmediatePropagation();
          e.preventDefault();
          const html = `<p> and <b>text</b><img src="${address}/p.png" onerror="alert(1)"></p>`;
          e.clipboardData.setData("text/html", html);
        },
        true,
      ),
    outside,
  );
  await page.keyboard.press("Control+c");
  await page.keyboard.press("Control+v");
  await expect(editor(page)).toContainText("and text");
  expect(await save(page, saved)).not.toMatch(/http|p\.png/);
  expect(seen.arrived).toEqual([]);
});

test("the page keeps nothing in the browser", async ({ page, context }) => {
  const saved = await openNote(page, "Start\n");
  await select(page, "Start");
  await page.keyboard.type("Changed");
  await save(page, saved);
  const kept = await page.evaluate(async () => [
    localStorage.length,
    sessionStorage.length,
    (await indexedDB.databases()).length,
    window.caches ? (await caches.keys()).length : 0,
  ]);
  expect(kept).toEqual([0, 0, 0, 0]);
  expect(await context.cookies()).toEqual([]);
  await clean();
});

// ---- As it is started by hand

test("the sample data of the server shows on every page", async ({ page }, info) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Graph" }).click();
  await expect(page.getByRole("status")).toHaveText(/^\d+ boxes, \d+ lines$/, { timeout: 20_000 });
  await page.getByRole("link", { name: "Code", exact: true }).click();
  await expect(page.locator(".cm-line.marked")).toBeInViewport();
  await page.getByRole("link", { name: "Compare" }).click();
  await expect(page.getByRole("status")).toHaveText(/^\d+ changes?$/);
  await page.getByRole("link", { name: "Note" }).click();
  await expect(editor(page)).toBeVisible();
  if (info.project.name !== "chromium") return clean(); // The browsers share this server and its one note.
  await select(page, "Finding");
  await page.keyboard.type("Result");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status")).toHaveText("Saved");
  await page.reload();
  await expect(editor(page)).toContainText("Result");
  await clean();
});
