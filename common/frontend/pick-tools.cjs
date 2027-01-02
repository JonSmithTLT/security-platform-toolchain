// Copy Vite, Vitest and the Playwright runner with all that they need out of an installed node_modules.
// The folder goes to /node_modules, above every project, where Node and npx find it when a project has none of its own.
// Usage: node pick-tools.cjs LOCKFILE INSTALLED OUTPUT
const fs = require("node:fs");
const path = require("node:path");

const TOOLS = ["@playwright/test", "playwright", "vite", "vitest"];
const [lockfile, installed, output] = process.argv.slice(2);
const packages = JSON.parse(fs.readFileSync(lockfile, "utf8")).packages;

// As Node does it: the copy nearest to the package that asks.
function find(from, name) {
  for (let at = from; ; at = at.slice(0, Math.max(0, at.lastIndexOf("/node_modules/")))) {
    const place = `${at ? `${at}/` : ""}node_modules/${name}`;
    if (place in packages) return place;
    if (!at) return undefined;
  }
}

const seen = new Map(); // {where it goes: where it is installed}
const todo = TOOLS.map((name) => [`${output}/${name}`, `node_modules/${name}`]);
while (todo.length) {
  const [target, place] = todo.pop();
  // Rocky Linux has glibc. npm installs the programs for musl beside those for glibc when a package does not say which it is.
  if (seen.has(target) || /musl/.test(place) || !fs.existsSync(`${path.dirname(installed)}/${place}`)) continue;
  seen.set(target, place);
  const about = packages[place];
  const peers = Object.keys(about.peerDependencies ?? {}).filter((name) => !about.peerDependenciesMeta?.[name]?.optional);
  for (const name of [...Object.keys({ ...about.dependencies, ...about.optionalDependencies }), ...peers]) {
    const next = find(place, name);
    // TypeScript gives a project what is in node_modules/@types of each folder above it. So types lie in the package that needs them.
    if (next) todo.push([name.startsWith("@types/") ? `${target}/node_modules/${name}` : `${output}/${next.slice("node_modules/".length)}`, next]);
  }
}
for (const [target, place] of [...seen].sort()) {
  const from = `${path.dirname(installed)}/${place}`;
  fs.cpSync(from, target, {
    recursive: true,
    filter: (file) => file !== `${from}/node_modules`,
  });
}
fs.cpSync(`${__dirname}/playwright-test`, `${output}/@playwright/test`, { recursive: true });
for (const folder of [".bin", ".spt"]) fs.mkdirSync(`${output}/${folder}`);
for (const [name, file] of [["playwright", "playwright/cli.js"], ["vite", "vite/bin/vite.js"], ["vitest", "vitest/vitest.mjs"]]) {
  fs.accessSync(`${output}/${file}`);
  fs.symlinkSync(`../${file}`, `${output}/.spt/${name}`);
  fs.symlinkSync(`/usr/local/bin/${name}`, `${output}/.bin/${name}`);
}
console.log(`${seen.size} packages for ${TOOLS.join(", ")}`);
