// Which Playwright runs for the project in this folder, and does it fit the browsers of the image?
// Prints the program. Says on stderr which copy it is, or what to run when it does not fit, and ends with 3.
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const semver = require("/usr/lib/node_modules/npm/node_modules/semver");

const read = (file) => {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return undefined;
  }
};
const NAMES = ["@playwright/test", "playwright"];
const image = read("/node_modules/playwright/package.json").version;
const install = `npm install -D @playwright/test@${image}`;
const above = [];
for (let dir = process.cwd(); dir !== "/"; dir = path.dirname(dir)) above.push(dir);
const where = process.env.SPT_FRONTEND_NPM_CACHE ? "Run this" : "Run this in the image spt-frontend-node-toolchain";
const say = (text) => console.error(`SPT: ${text}`);
// Only in the image without browsers. Tests that open no page run there, so this is no refusal. Somebody who added the libraries
// to an image of their own has browsers too.
const missing = "/opt/spt-frontend/no-browsers.txt";
if (fs.existsSync(missing) && !fs.existsSync("/usr/lib64/libnspr4.so")) process.stderr.write(fs.readFileSync(missing));

const own = above.find((dir) => fs.existsSync(`${dir}/node_modules/.bin/playwright`));
const project = own ?? above.find((dir) => fs.existsSync(`${dir}/package.json`));
const list = read(`${project}/package.json`) ?? {};
const locked = NAMES.map((name) => read(`${project}/package-lock.json`)?.packages?.[`node_modules/${name}`]?.version).find(Boolean);

if (own) {
  // The package can be in another folder than its program, so the program is asked.
  const version = spawnSync(`${own}/node_modules/.bin/playwright`, ["--version"], { encoding: "utf8" }).stdout?.match(/\d+\.\d+\.\d+\S*/)?.[0];
  if (version && version !== image) {
    const repair = locked === image ? "npm ci" : install;
    say(`The project has Playwright ${version}, and the browsers of this image fit ${image}. ${where}, then the tests again:\n  ${repair}`);
    process.exit(3);
  }
  if (version && locked && locked !== version) {
    say(`package-lock.json names Playwright ${locked}, and ${version} is installed. Others get ${locked}. To name ${version} there too:\n  ${install}`);
  }
  say(`Playwright ${version ?? ""} of the project, in ${own}/node_modules`);
  console.log(`${own}/node_modules/.bin/playwright`);
} else {
  const named = NAMES.map((name) => list.devDependencies?.[name] ?? list.dependencies?.[name]).find(Boolean);
  const other = locked && locked !== image ? locked : named && semver.validRange(named) && !semver.satisfies(image, named) ? named : undefined;
  if (other) {
    say(`The project names Playwright ${other}, and nothing is installed. This image has ${image}, which its browsers fit. ${where}, then the tests again:\n  ${install}`);
    process.exit(3);
  }
  say(`Playwright ${image} of the image. The project has none of its own`);
  console.log("/node_modules/.spt/playwright");
}
