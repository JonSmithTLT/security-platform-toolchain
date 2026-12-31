// Which Playwright runs for the project in this folder, and does it fit the browsers of the image?
// Prints the program. Says on stderr which copy it is, or what to run when it does not fit.
const fs = require("node:fs");
const path = require("node:path");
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
const say = (text) => console.error(`SPT: ${text}`);

const own = above.find((dir) => fs.existsSync(`${dir}/node_modules/.bin/playwright`));
const project = own ?? above.find((dir) => fs.existsSync(`${dir}/package.json`));
const list = read(`${project}/package.json`) ?? {};
const locked = NAMES.map((name) => read(`${project}/package-lock.json`)?.packages?.[`node_modules/${name}`]?.version).find(Boolean);

if (own) {
  const version = read(`${own}/node_modules/playwright/package.json`)?.version;
  if (version !== image) {
    const repair = locked === image ? "npm ci" : install;
    say(`The project has Playwright ${version}, and the browsers of this image fit ${image}. Run this, then the tests again:\n  ${repair}`);
    process.exit(1);
  }
  if (locked && locked !== version) {
    say(`package-lock.json names Playwright ${locked}, and ${version} is installed. Others get ${locked}. To name ${version} there too:\n  ${install}`);
  }
  say(`Playwright ${version} of the project, in ${own}/node_modules`);
  console.log(`${own}/node_modules/.bin/playwright`);
} else {
  const named = NAMES.map((name) => list.devDependencies?.[name] ?? list.dependencies?.[name]).find(Boolean);
  const other = locked && locked !== image ? locked : named && semver.validRange(named) && !semver.satisfies(image, named) ? named : undefined;
  if (other) {
    say(`The project names Playwright ${other}, and nothing is installed. This image has ${image}, which its browsers fit. Run this, then the tests again:\n  ${install}`);
    process.exit(1);
  }
  say(`Playwright ${image} of the image. The project has none of its own`);
  console.log("/node_modules/.spt/playwright");
}
