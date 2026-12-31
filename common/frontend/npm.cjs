#!/usr/bin/env node
// npm, with what this image adds. It reads the settings with npm's own code, so an option, an .npmrc or a proxy means here
// what it means to npm. If they can't be read, or a registry answers, npm runs unchanged.
// - In a folder without a package.json, npm would install into the image's own tools in /node_modules, which are above it.
// - Without a registry, npm says the same of a package that is in the image as of one that is not, after more than a minute.
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const NPM = "/usr/lib/node_modules/npm";
const HOME = "/opt/spt-frontend";
const CACHE = process.env.SPT_FRONTEND_NPM_CACHE; // The browser image has no packages to install.
const from = (name) => require(`${NPM}/node_modules/${name}`);
const add = (...options) => {
  const end = process.argv.indexOf("--");
  process.argv.splice(end < 0 ? process.argv.length : end, 0, ...options);
};

async function settings() {
  const Config = from("@npmcli/config");
  const { definitions, flatten, shorthands } = from("@npmcli/config/lib/definitions");
  // It writes what it reads into the environment that it gets, so this is a copy.
  const config = new Config({ npmPath: NPM, definitions, flatten, shorthands, argv: [...process.argv], env: { ...process.env } });
  await config.load();
  return config;
}

// Only what npm calls a network fault is one. A registry that refuses a login or has a strange certificate is there.
const AWAY = /^(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENETUNREACH|EHOSTUNREACH|ERR_SOCKET_TIMEOUT|EIDLETIMEOUT|ECONNECTIONTIMEOUT)$/;
async function answers(registry, options) {
  const away = new Promise((resolve) => setTimeout(resolve, 3000, false));
  const asked = from("npm-registry-fetch")("/-/ping", { ...options, registry, offline: false, preferOffline: false, cache: null, fetchRetries: 0, retry: { retries: 0 }, timeout: 3000 })
    .then(() => true, (error) => !AWAY.test(error.code ?? ""));
  return Promise.race([asked, away]);
}

// npm writes into its cache even when it only reads from it, and the image's belongs to root. So these commands get a copy
// in /tmp, once in each container. It is small: the packages in it are links.
function ownCache() {
  const image = `${CACHE}/_cacache`;
  try {
    fs.accessSync(`${image}/index-v5`, fs.constants.W_OK);
    return CACHE;
  } catch {}
  const which = crypto.createHash("sha256").update(fs.readFileSync(`${HOME}/version.json`)).digest("hex").slice(0, 12);
  const place = `${os.tmpdir()}/spt-npm-cache-${process.getuid()}-${which}`;
  const mine = () => {
    const about = fs.lstatSync(place, { throwIfNoEntry: false });
    return about?.isDirectory() && about.uid === process.getuid();
  };
  if (!mine()) {
    const made = fs.mkdtempSync(`${place}-`);
    fs.cpSync(`${image}/index-v5`, `${made}/_cacache/index-v5`, { recursive: true });
    for (const one of fs.readdirSync(`${image}/content-v2`, { recursive: true, withFileTypes: true })) {
      if (!one.isFile()) continue;
      const folder = `${made}/_cacache${one.parentPath.slice(image.length)}`;
      fs.mkdirSync(folder, { recursive: true });
      fs.symlinkSync(`${one.parentPath}/${one.name}`, `${folder}/${one.name}`);
    }
    try {
      fs.renameSync(made, place);
    } catch {
      // Another npm was faster, or something else has the name.
      if (!mine()) return made;
      fs.rmSync(made, { recursive: true });
    }
  }
  return place;
}

// Put the lists of versions into the cache, once in each. In the image they would take 12 MB, because npm keeps each in a
// folder of its own, and here they take a part of a second.
async function fill(cache, lists) {
  const done = `${cache}/spt-lists`;
  if (fs.existsSync(done)) return;
  const cacache = from("cacache");
  // A short list when npm installs, and a full one for `npm view`. It finds only an answer to the same request.
  const kinds = ["application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*", "application/json"];
  const put = async (list) => {
    const url = `https://registry.npmjs.org/${list.name.replace("/", "%2f")}`;
    for (const accept of kinds) {
      // As npm's own make-fetch-happen stores an answer.
      const metadata = {
        time: Date.now(), url, reqHeaders: { accept }, options: { compress: true },
        resHeaders: { "content-type": "application/json", date: new Date().toUTCString() },
      };
      await cacache.put(`${cache}/_cacache`, `make-fetch-happen:request-cache:${url}`, JSON.stringify(list), { metadata });
    }
  };
  await Promise.all(lists.map(put));
  fs.writeFileSync(done, "");
}

// What was asked for by name and is not in the image.
function absent(names, lists) {
  const npa = from("npm-package-arg");
  const semver = from("semver");
  const have = new Map(lists.map((list) => [list.name, Object.keys(list.versions)]));
  return names.flatMap((name) => {
    let asked;
    try {
      asked = npa(name);
    } catch {
      return []; // npm says what is wrong with it.
    }
    if (asked.type === "alias") asked = asked.subSpec;
    if (!asked.registry) return [];
    const versions = have.get(asked.name);
    const there = versions && (asked.type === "tag" ? ["latest", "*"].includes(asked.fetchSpec) : semver.maxSatisfying(versions, asked.fetchSpec));
    return there ? [] : [`${name}.${versions ? ` It has ${versions.join(" and ")}.` : ""}`];
  });
}

async function prepare() {
  let config = await settings();
  if (!config.get("global") && config.localPrefix === "/" && process.cwd() !== "/") {
    add("--prefix", process.cwd());
    config = await settings();
  }
  const [word, ...names] = config.parsedArgv.remain;
  const command = require(`${NPM}/lib/utils/cmd-list.js`).deref(word);
  if (!CACHE || !["install", "view", "uninstall", "update", "exec"].includes(command)) return;
  const options = config.flat;
  const scopes = Object.keys(options).filter((key) => /^@.*:registry$/.test(key));
  const registries = [...new Set([options.registry, ...scopes.map((key) => options[key])])];
  const usual = config.get("cache") === CACHE;
  if (!config.get("offline") && (await Promise.all(registries.map((one) => answers(one, options)))).includes(true)) {
    if (usual) process.env.npm_config_cache = ownCache();
    return;
  }
  const lists = JSON.parse(fs.readFileSync(`${HOME}/lists.json`, "utf8"));
  // After the package of `npm view` come the fields to show. Other commands name what the project has already.
  const missing = absent(command === "install" ? names : command === "view" ? names.slice(0, 1) : [], lists);
  if (missing.length) {
    for (const one of missing) console.error(`SPT: This image does not have ${one}`);
    console.error(`${command === "install" ? "Nothing was installed. " : ""}This lists what the image has:\n  spt-frontend-version --packages`);
    process.exit(1);
  }
  try {
    const cache = usual ? ownCache() : config.get("cache");
    await fill(cache, lists);
    if (usual) process.env.npm_config_cache = cache;
  } catch (error) {
    console.error(`SPT: npm can't write into ${error.path ?? os.tmpdir()} (${error.code}), so it can't install a package by its name here. With --read-only, start the container with --tmpfs /tmp too.`);
  }
  // The lists have the addresses of npm's own registry.
  add("--offline", "--registry=https://registry.npmjs.org/", ...scopes.map((key) => `--${key}=https://registry.npmjs.org/`));
}

prepare()
  .catch(() => {}) // npm says better what is wrong with its settings.
  .then(() => {
    process.argv[1] = `${NPM}/bin/npm-cli.js`;
    require(`${NPM}/lib/cli.js`)(process);
  });
