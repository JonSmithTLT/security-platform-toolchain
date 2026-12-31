// Before npm installs or shows NAME: does a registry answer, and if not, is NAME in this image?
// npm itself asks again and again for more than a minute, also about packages that it can do without.
// Exit code: 0 a registry answers, 10 none does, 1 nor is the package here.
const fs = require("node:fs");
const net = require("node:net");
const { execFileSync } = require("node:child_process");
const npa = require("/usr/lib/node_modules/npm/node_modules/npm-package-arg");
const semver = require("/usr/lib/node_modules/npm/node_modules/semver");

const LISTS = "/opt/spt-frontend/lists.json";
if (!process.env.SPT_FRONTEND_NPM_CACHE) process.exit(0); // The browser image has no packages to install.
const have = Object.fromEntries(JSON.parse(fs.readFileSync(LISTS, "utf8")).map((list) => [list.name, Object.keys(list.versions)]));
const words = process.argv.slice(2);
const VALUE = /^(-w|--(prefix|workspace|registry|cache|omit|include|tag|loglevel|install-strategy|userconfig))$/;
const INSTALL = ["install", "i", "add"];
const plain = words.filter((word, i) => !word.startsWith("-") && !VALUE.test(words[i - 1] ?? ""));
const names = plain.slice(1);
// After the package of `npm view` come the fields to show. The other commands name what the project has already.
const asked = INSTALL.includes(plain[0]) ? names : ["view", "info", "show"].includes(plain[0]) ? names.slice(0, 1) : [];
const absent = [];
for (const word of asked) {
  let spec;
  try {
    spec = npa(word);
  } catch {
    continue; // npm says what is wrong with it.
  }
  if (spec.type === "alias") spec = spec.subSpec;
  if (!spec.registry) continue;
  const versions = have[spec.name];
  const there = versions && (spec.type === "tag" ? ["latest", "*"].includes(spec.fetchSpec) : semver.maxSatisfying(versions, spec.fetchSpec));
  if (!there) absent.push({ word, versions });
}

function alone() {
  if (!absent.length) process.exit(10);
  for (const { word, versions } of absent) {
    console.error(`SPT: This image does not have ${word}.${versions ? ` It has ${versions.join(" and ")}.` : ""}`);
  }
  console.error(`${INSTALL.includes(plain[0]) ? "Nothing was installed. " : ""}This lists what the image has:\n  spt-frontend-version --packages`);
  process.exit(1);
}
if (words.includes("--offline")) alone();
// The registry can stand in an .npmrc of the project or of the person. npm looks for the first in the folder of --prefix.
const inFolder = words.includes("--prefix") ? ["--prefix", words[words.indexOf("--prefix") + 1]] : [];
const registry = () => execFileSync("/usr/bin/npm", [...inFolder, "config", "get", "registry"], { encoding: "utf8" }).trim();
const at = new URL(process.env.npm_config_https_proxy || process.env.HTTPS_PROXY || process.env.https_proxy || registry());
const socket = net.connect(at.port || (at.protocol === "http:" ? 80 : 443), at.hostname);
const timer = setTimeout(alone, 3000);
socket.on("error", alone).on("connect", () => (clearTimeout(timer), process.exit(0)));
