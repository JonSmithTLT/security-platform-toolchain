// Run by tests/containers/qualify_frontend.py inside the offline Node carrier.
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const carrier = "/opt/spt-frontend";
const hashes = file => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
const read = file => JSON.parse(fs.readFileSync(file));
const timings = {};

function requireCheck(condition, code) {
  if (!condition) throw new Error(code);
}

function checkInstallHooks({ scripts = {} }) {
  // This fixture has no reviewed root lifecycle hooks. A dependency's
  // hasInstallScript flag alone cannot tell us whether its hook is needed.
  const hooks = ["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"];
  requireCheck(!hooks.some(name => scripts[name]?.trim()), "unreviewed_install_hook");
}

function checkNpmResult(stage, cmd) {
  const cacheMiss = cmd.status === 1 && /\bENOTCACHED\b/.test(cmd.stderr);
  if (stage === "cache_control") {
    requireCheck(cacheMiss && /react-\d+\.\d+\.\d+\.tgz/.test(cmd.stderr), "cache_control_failed");
  } else {
    requireCheck(stage !== "install" || !cacheMiss, "missing_cached_package");
    requireCheck(cmd.status === 0, stage + "_failed");
  }
}

function npm(stage, cwd, args, env = {}) {
  const started = Date.now();
  const cmd = spawnSync("npm", args, {
    cwd, encoding: "utf8", timeout: 120000,
    env: { ...process.env, ...env, npm_config_cache: "/work/cache",
           npm_config_offline: "true", npm_config_ignore_scripts: "true" },
  });
  timings[stage] = Date.now() - started;
  checkNpmResult(stage, cmd);
  return cmd.stdout;
}

function build() {
  requireCheck(process.getuid() !== 0 && process.versions.node.startsWith("22."), "wrong_runtime");
  const verify = spawnSync("sha256sum", ["--check", "--quiet", "SHA256SUMS"], { cwd: carrier });
  requireCheck(verify.status === 0, "damaged_carrier");
  const metadata = read(carrier + "/frontend-npm-manifest.json");
  const manifest = hashes(carrier + "/package/package.json");
  const lock = hashes(carrier + "/package/package-lock.json");
  checkInstallHooks(read("/inputs/package.json"));
  requireCheck(hashes("/inputs/package.json") === manifest && hashes("/inputs/package-lock.json") === lock &&
               metadata.lockfile_sha256 === lock && metadata.node === process.version, "carrier_mismatch");

  fs.cpSync(carrier + "/npm-cache", "cache", { recursive: true });
  fs.cpSync("/inputs", "project", { recursive: true });
  const npmVersion = npm("version", "project", ["--version"]).trim();
  const install = ["ci", "--offline", "--ignore-scripts", "--no-audit", "--no-fund"];
  npm("install", "project", install);
  npm("tests", "project", ["run", "test", "--", "--maxWorkers=1", "--reporter=json", "--outputFile=/work/tests.json"]);
  const tests = read("tests.json");
  requireCheck(tests.success && tests.numPassedTests === 2 && tests.numTotalTests === 2, "tests_skipped");

  // A second build changes only the stamp. Both outputs must reach the browser.
  fs.mkdirSync("proof");
  for (const version of ["first", "current"]) {
    const id = process.env.SPT_BUILD_ID + "-" + version;
    npm(version, "project", ["run", "build"], { VITE_BUILD_ID: id });
    const js = fs.readdirSync("project/dist/assets").filter(name => name.endsWith(".js"));
    requireCheck(js.some(file => fs.readFileSync("project/dist/assets/" + file, "utf8").includes(id)),
                 "missing_build_id");
    fs.renameSync("project/dist", "proof/" + version);
  }
  requireCheck(hashes("project/package.json") === manifest && hashes("project/package-lock.json") === lock,
               "input_changed");

  // The browser gets only the compiled sites, the runner and its locked packages.
  const packages = read("project/package-lock.json").packages;
  for (const dep of ["playwright", "playwright-core", "@playwright/test"]) {
    const name = "node_modules/" + dep;
    const version = read(`project/${name}/package.json`).version;
    requireCheck(version === packages[name].version && version === packages["node_modules/playwright"].version,
                 "runner_mismatch");
    fs.cpSync("project/" + name, "proof/" + name, { recursive: true });
  }
  fs.copyFileSync("/inputs/browser.cjs", "proof/browser.cjs");
  const chromium = read("proof/node_modules/playwright-core/browsers.json").browsers
    .find(item => item.name === "chromium");

  // Remove the content-addressed React tarball only from this writable copy.
  // Retry the exact lock in an empty directory. An arbitrary install error cannot pass.
  const integrity = packages["node_modules/react"].integrity;
  requireCheck(integrity.startsWith("sha512-"), "missing_integrity");
  const hash = Buffer.from(integrity.slice(7), "base64").toString("hex");
  fs.unlinkSync(path.join("cache/_cacache/content-v2/sha512", hash.slice(0, 2), hash.slice(2, 4), hash.slice(4)));
  fs.mkdirSync("missing");
  for (const file of ["package.json", "package-lock.json"]) fs.copyFileSync("/inputs/" + file, "missing/" + file);
  npm("cache_control", "missing", install);
  return {
    node: process.version, npm: npmVersion, os: process.platform, arch: process.arch,
    glibc: process.report.getReport().header.glibcVersionRuntime,
    manifest, lock, carrier_checksums: hashes(carrier + "/SHA256SUMS"),
    playwright: packages["node_modules/playwright"].version,
    expected_chromium: chromium.browserVersion, expected_revision: chromium.revision,
    install: "ok", tests: tests.numPassedTests, builds: ["first", "current"],
    cache_control: "ENOTCACHED", elapsed_ms: timings,
  };
}

module.exports = { checkInstallHooks, checkNpmResult };
if (require.main === module) {
  try {
    console.log(JSON.stringify(build()));
  } catch (error) {
    console.log(JSON.stringify({ failure: /^[a-z_]+$/.test(error.message) ? error.message : "build_failed" }));
    process.exitCode = 1;
  }
}
