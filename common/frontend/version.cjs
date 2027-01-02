#!/usr/bin/env node
// spt-frontend-version: what this image has, for an agent. Always the same bytes for the same image.
//   spt-frontend-version             versions, places, and the commands to list and to add packages
//   spt-frontend-version --packages  each package and the versions that can be installed without a network. `chosen` names
//                                    those that an app asks for. The others are there because these need them
//   spt-frontend-version --write SPT_VERSION    for the recipe: ask each program and keep the answer
const fs = require("node:fs");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");

const HOME = "/opt/spt-frontend";
const answer = (holds, data, error = null) =>
  JSON.stringify({ schema: "spt.answer/1", data_schema: holds, status: error ? "error" : "ok", gaps: [], next: null, data, error }, null, 2) + "\n";
const [option, spt] = process.argv.slice(2);

if (option === "--write") {
  const said = (...command) => execFileSync(command[0], [...command.slice(1), "--version"], { encoding: "utf8" }).match(/\d+\.\d+\.\d+\S*/)[0].replace(/,$/, "");
  const versions = { spt };
  for (const name of ["node", "npm", "vite", "vitest", "playwright"]) versions[name] = said(name);
  const places = { tools: "/node_modules", lockfile: `${HOME}/package/package-lock.json` };
  const lockfile = crypto.createHash("sha256").update(fs.readFileSync(places.lockfile)).digest("hex");
  places.npm_cache = process.env.npm_config_cache;
  const commands = { list_packages: "spt-frontend-version --packages", add_package: "npm install NAME" };
  if (!fs.existsSync(`${HOME}/no-browsers.txt`)) {
    // check.cjs starts both when the image is built, and compares what they say with this list.
    const { browsers } = require("/node_modules/playwright-core/browsers.json");
    for (const name of ["chromium", "firefox"]) versions[name] = browsers.find((one) => one.name === name).browserVersion;
    places.browsers = process.env.PLAYWRIGHT_BROWSERS_PATH;
    commands.test_in_browsers = "playwright test";
  }
  const fits = { node: versions.node, playwright: versions.playwright, lockfile_sha256: lockfile };
  const data = { image: "frontend", versions, fits, places, commands, packages_are_in: "frontend", browsers_are_in: "frontend" };
  fs.writeFileSync(`${HOME}/version.json`, answer("spt.frontend-version/1", data));
} else if (option === "--packages") {
  const lists = JSON.parse(fs.readFileSync(`${HOME}/lists.json`, "utf8"));
  // npm also has to know those for other systems, and those that come inside another package.
  const fits = (allowed, here) => !allowed || (allowed.includes(here) || !allowed.some((one) => !one.startsWith("!"))) && !allowed.includes(`!${here}`);
  const here = (one) => one.dist.tarball && fits(one.os, "linux") && fits(one.cpu, "x64") && fits(one.libc, "glibc");
  const packages = {};
  for (const { name, versions } of lists) {
    // Not every package for musl says so in the lockfile.
    const found = /musl/.test(name) ? [] : Object.keys(versions).filter((version) => here(versions[version]));
    if (found.length) packages[name] = found;
  }
  const app = JSON.parse(fs.readFileSync(`${HOME}/package/package-lock.json`, "utf8")).packages[""];
  const chosen = Object.keys({ ...app.dependencies, ...app.devDependencies }).sort();
  process.stdout.write(answer("spt.frontend-packages/1", { count: Object.keys(packages).length, chosen, packages }));
} else if (option === "--help") {
  const { data } = JSON.parse(fs.readFileSync(`${HOME}/version.json`, "utf8"));
  const line = `docker run --rm --network none registry.internal/security-platform/spt-${data.image}:${data.versions.chromium ? "latest" : data.versions.spt} spt-frontend-version`;
  console.log(`usage: docker run [DOCKER'S OPTIONS] IMAGE spt-frontend-version [--packages]

Tells a program what this image has. The answer is always the same for the same image.

Most often
  The versions, where the tools are, and the commands to list and to add packages:
    ${line}
  Each package that npm can install without a network:
    ${line} --packages

Options
  --packages  each package with its versions. \`chosen\` names those that an app asks for. The others are there because
              these need them (default: the versions of the image)

Guide: docs/tasks/frontend-images.md in SPT's folder
Next:  Start a tool in the same way, in the folder of the app: vite build, vitest run${data.versions.chromium ? ", playwright test" : ", npm install NAME"}`);
} else if (option === undefined) {
  process.stdout.write(fs.readFileSync(`${HOME}/version.json`));
} else {
  process.stdout.write(answer(null, null, { code: "INVALID_ARGUMENTS", message: `There is no ${option}. Did you mean --packages? This works: spt-frontend-version --packages`, retry: "no" }));
  process.exitCode = 2;
}
