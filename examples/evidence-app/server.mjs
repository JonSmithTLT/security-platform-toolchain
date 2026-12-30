// Serves dist/ under a strict policy, and the sample data. Yours has its own data, and needs the policy and the nonce.
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const sample = (name) => readFileSync(join(here, "data", name), "utf8");
let note; // A real site stores it. This one forgets it when it stops.

/** Answers /api/..., and leaves every other address to the next one. */
export async function api(request, response, next) {
  const json = (data) => response.setHeader("Content-Type", "application/json").end(JSON.stringify(data));
  const refuse = (status) => response.writeHead(status, { Connection: "close" }).end();
  const path = request.url.split("?")[0];
  if (path === "/api/graph") return json(JSON.parse(sample("graph.json")));
  if (path === "/api/code") {
    return json({ name: "cargo.c", text: sample("cargo.c"), before: sample("cargo-before.c") });
  }
  if (path !== "/api/note") return next();
  if (request.method !== "PUT") return json({ text: note ?? sample("note.md") });
  try {
    let body = "";
    for await (const part of request.setEncoding("utf8")) {
      body += part;
      if (body.length > 10_000_000) return refuse(413);
    }
    const { text } = JSON.parse(body);
    if (typeof text !== "string") return refuse(400);
    note = text;
  } catch {
    return refuse(400);
  }
  response.writeHead(204).end();
}

const TYPES = {
  ".js": "text/javascript",
  ".css": "text/css",
  ".html": "text/html; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

/** Every answer has the policy, because a worker takes it from its own file. */
function setPolicy(response) {
  const nonce = randomBytes(16).toString("base64");
  const policy = [
    "default-src 'none'",
    "script-src 'self'",
    `style-src 'self' 'nonce-${nonce}'`,
    "worker-src 'self'",
    "connect-src 'self'",
    "img-src 'self'",
    "font-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ];
  response
    .setHeader("Content-Security-Policy", policy.join("; "))
    .setHeader("X-Content-Type-Options", "nosniff");
  return nonce;
}

function page(request, response, nonce) {
  const path = join(here, "dist", normalize(join("/", request.url.split("?")[0])));
  const type = extname(path);
  if (type && type !== ".html") {
    if (!statSync(path, { throwIfNoEntry: false })?.isFile()) return response.writeHead(404).end();
    return response
      .setHeader("Content-Type", TYPES[type] ?? "application/octet-stream")
      .end(readFileSync(path));
  }
  // Every other address is a page of the app, so that a reload works.
  response
    .writeHead(200, { "Content-Type": TYPES[".html"], "Cache-Control": "no-store" })
    .end(readFileSync(join(here, "dist/index.html"), "utf8").replaceAll("__NONCE__", nonce));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 4173);
  const host = process.env.HOST ?? "127.0.0.1";
  if (!existsSync(join(here, "dist/index.html"))) {
    console.error("There is no finished site yet. Run npm run build first.");
    process.exit(1);
  }
  createServer((request, response) => {
    const nonce = setPolicy(response);
    api(request, response, () => page(request, response, nonce)).catch((error) => {
      console.error(error);
      response.destroy();
    });
  }).listen(port, host, () => console.log(`http://localhost:${port}`));
}
