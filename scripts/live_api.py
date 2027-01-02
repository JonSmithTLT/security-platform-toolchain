"""The APIs that the live page of `spt run web --live` reaches: those that the app's own Vite settings name as a proxy, and nothing else.

The page's container has no network, because it runs the code of the project. So each address gets a socket in a folder of the run, and a
container that runs nothing of the project joins that to the API. In the page's container, REACH leads Vite there.
run_guard.py keeps to which addresses a person said yes.
"""

import json
import re
from urllib.parse import urlsplit

import browser_tests
import spt_version

# Vite reads its settings itself, with .env and all that they import.
ASK = """import { writeFileSync } from "node:fs";
import { resolveConfig } from "vite";
const { server } = await resolveConfig({ logLevel: "silent" }, "serve", "development"), found = [];
for (const one of Object.values(server.proxy ?? {})) for (const to of [one?.target ?? one, one?.forward]) {
  if (typeof to === "string" || to instanceof URL) found.push(String(to));
  else if (to?.host && to.port) found.push(`${to.protocol ?? "http:"}//${to.host}:${to.port}`);
}
writeFileSync(process.argv[1], JSON.stringify(found));
process.exit(0);"""
# Loaded by Vite alone. An address that nobody joined stays out of reach, and the log says so once.
# A connection with TLS has its kind of socket from the start, so it gets one that leads there already.
REACH = """const net = require("net"), tls = require("tls"), secure = tls.connect, joined = JSON.parse(process.env.SPT_REACHES), told = new Set(), connect = net.Socket.prototype.connect;
const nameOf = to => `${String(to.host ?? to.hostname ?? "localhost").replace(/^\\[|\\]$/g, "").toLowerCase()}:${to.port}`;
tls.connect = function (...given) {
  const [first, then] = net._normalizeArgs(given), to = { ...first, ...given.find((one, at) => at && one && typeof one === "object") }, way = to.port && !to.socket && !to.path && joined[nameOf(to)];
  return way ? secure.call(this, { ...to, socket: net.connect(way) }, ...(then ? [then] : [])) : secure.apply(this, given);
};
net.Socket.prototype.connect = function (...given) {
  const list = Array.isArray(given[0]) ? given[0] : net._normalizeArgs(given), to = list[0];
  if (to && to.port && !to.path) {
    const name = nameOf(to);
    if (joined[name]) { list[0] = { ...to, path: joined[name], host: undefined, port: undefined, lookup: undefined }; return connect.call(this, list); }
    if (!told.has(name) && told.size < 20) { told.add(name); console.error(`SPT: this page has no way to ${name}. It reaches only what its settings named when it started. After a change, end it and start it again.`); }
  }
  return connect.apply(this, given);
};"""

# Runs with a network, and nothing of the project. It ends by itself once the page is gone.
JOIN = """const net = require("net"), fs = require("fs"), [log, ...rows] = process.argv.slice(1); let lost = 0;
const say = text => { try { fs.appendFileSync(log, `SPT: ${text}\\n`); } catch {} };
for (const row of rows) {
  const { socket, host, port, address } = JSON.parse(row); let well = true;
  const open = (good, bad) => {
    let there = false;
    const api = net.connect({ host, port }), slow = setTimeout(() => api.destroy(new Error("no answer within 10 seconds")), 10000);
    api.on("connect", () => { clearTimeout(slow); there = true; if (!well) say(`${address} answers now`); well = true; good(api); });
    api.on("error", error => { clearTimeout(slow); if (there) return bad();
      const why = error.code ?? error.errors?.[0]?.code ?? error.message;
      const text = `${address} does not answer: ${why}. ${/^(ENOTFOUND|EAI_AGAIN)$/.test(why) ? "No machine and no container has that name now. If it is a container, start it, then end this page and start it again." : "Start it, and the page reaches it at once."}`;
      if (well) say(text);
      well = false; bad(text); });
    return api;
  };
  net.createServer({ allowHalfOpen: true }, page => {
    page.on("error", () => page.destroy());
    const api = open(api => page.pipe(api).pipe(page), said => {
      if (!said || !address.startsWith("http:")) return page.destroy();
      const text = `SPT: ${said}\\n`;
      page.resume(); page.end(`HTTP/1.1 502 Bad Gateway\\r\\nContent-Type: text/plain\\r\\nContent-Length: ${text.length}\\r\\nConnection: close\\r\\n\\r\\n${text}`);
    });
    page.on("close", () => api.destroy());
  }).listen(socket);
  open(api => api.destroy(), () => {});
}
setInterval(() => net.connect("/door/page").on("connect", function () { lost = 0; this.destroy(); }).on("error", () => { if (++lost > 2) process.exit(0); }), 2000);"""

PLACE = re.compile(r"[A-Za-z0-9._-]{1,253}|[0-9A-Fa-f:.]{2,45}")
PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443}
MOST = 20


def address_of(text):
    """What an address names, in one way of writing: http://127.0.0.1:8000. None if it is no address of a server."""
    try:
        parts = urlsplit(str(text))
        host, port = (parts.hostname or "").lower(), parts.port or PORTS.get(parts.scheme)
    except ValueError:
        return None
    if parts.scheme not in PORTS or not PLACE.fullmatch(host) or not port:
        return None
    return f"{'https' if PORTS[parts.scheme] == 443 else 'http'}://{f'[{host}]' if ':' in host else host}:{port}"


def named(file):
    """The addresses that Vite wrote down. The code of the project ran there, so this takes nothing from it on trust."""
    try:
        with spt_version.opened(file, links=False) as stream:
            found = json.loads(stream.read(1 << 16))
    except (OSError, ValueError):
        return []
    return list(dict.fromkeys(filter(None, map(address_of, found))))[:MOST] if isinstance(found, list) else []


def key(address):
    """As REACH looks for it."""
    parts = urlsplit(address)
    return f"{parts.hostname}:{parts.port}"


def ways(addresses):
    """(options for Docker's network, [what JOIN is told]) for each network that has one of these APIs."""
    found = {}
    for number, address in enumerate(addresses):
        host, options = urlsplit(address).hostname, browser_tests.network(address)
        row = {"socket": f"/door/api-{number}", "host": "127.0.0.1" if host == "host.docker.internal" else host, "port": urlsplit(address).port, "address": address}
        found.setdefault(tuple(options), []).append(json.dumps(row))
    return list(found.items())
