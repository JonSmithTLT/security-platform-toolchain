#!/usr/bin/env node
// npm, with what this image adds. It reads the settings with npm's own code, so an option, an .npmrc or a proxy means here
// what it means to npm. If they can't be read, or a registry answers, npm runs unchanged.
// - In a folder without a package.json, npm would install into the image's own tools in /node_modules, which are above it.
// - Without a registry, npm says the same of a package that is in the image as of one that is not, after more than a minute.
const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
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

// Does a registry answer that this command needs? A child asks, and is stopped after LIMIT: a name that is looked up can't be
// given up in the same process, and Node would wait for it at its end. It says yes also for a registry that is there and slow.
const LIMIT = 3000;
// Only no way to it means that it is away. A registry that refuses a login or has a strange certificate is there.
const AWAY = /^(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENETUNREACH|EHOSTUNREACH|ERR_SOCKET_TIMEOUT|EIDLETIMEOUT|ECONNECTIONTIMEOUT)$/;
const ASK = "SPT_NPM_ASK";

function answers(registries) {
  const { stdout } = spawnSync(process.execPath, [__filename, ...process.argv.slice(2)], {
    env: { ...process.env, [ASK]: JSON.stringify(registries) }, stdio: ["ignore", "pipe", "ignore"], timeout: LIMIT + 700, killSignal: "SIGKILL", encoding: "utf8",
  });
  // A busy machine can stop the child before its own limit. What it reached by then counts.
  return /(yes|reached)$/.test(stdout);
}

async function ask(registries) {
  const options = (await settings()).flat;
  const { getProxy } = from("@npmcli/agent/lib/proxy.js");
  const say = (word) => {
    fs.writeSync(1, word);
    process.kill(process.pid, "SIGKILL");
  };
  let reached = false;
  const proxied = () => {
    reached = true;
    fs.writeSync(1, "reached");
  };
  const requests = registries.map((registry) => {
    const proxy = getProxy(new URL(registry), options);
    const at = new URL(proxy ?? registry);
    const port = at.port || { "http:": 80, "https:": 443 }[at.protocol] || 1080;
    net.connect(port, at.hostname).on("connect", () => (proxy ? proxied() : say("yes"))).on("error", () => {});
    // A proxy can be there and the registry behind it not, so npm's own request says it.
    return from("npm-registry-fetch")("/-/ping", { ...options, registry, offline: false, preferOffline: false, cache: null, fetchRetries: 0, retry: { retries: 0 } })
      .then(() => say("yes"), (error) => AWAY.test(error.code ?? "") || say("yes"));
  });
  setTimeout(() => say(reached ? "yes" : "no"), LIMIT);
  await Promise.all(requests);
  say("no");
}

// npm writes into its cache even when it only reads from it, and the image's belongs to root. So these commands get a copy
// in /tmp, once in each container. It is small: the packages in it are links.
function copyOfCache() {
  const which = crypto.createHash("sha256").update(fs.readFileSync(`${HOME}/version.json`)).digest("hex").slice(0, 12);
  return `${os.tmpdir()}/spt-npm-cache-${process.getuid()}-${which}`;
}
function ownCache() {
  const image = `${CACHE}/_cacache`;
  try {
    fs.accessSync(`${image}/index-v5`, fs.constants.W_OK);
    return CACHE;
  } catch {}
  const place = copyOfCache();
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
    const url = `https://registry.npmjs.org/${list.name.replaceAll("/", "%2f")}`;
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

// What a name on the command line means to npm.
function asked(name) {
  try {
    const one = from("npm-package-arg")(name);
    return one.type === "alias" ? one.subSpec : one;
  } catch {
    return undefined; // npm says what is wrong with it.
  }
}

// What was asked for by name and is not in the image.
function absent(names, lists) {
  const semver = from("semver");
  const have = new Map(lists.map((list) => [list.name, Object.keys(list.versions).filter((version) => list.versions[version].dist.tarball)]));
  return names.flatMap((name) => {
    const one = asked(name);
    if (!one?.registry) return [];
    const versions = have.get(one.name)?.length ? have.get(one.name) : undefined;
    const there = versions && (one.type === "tag" ? ["latest", "*"].includes(one.fetchSpec) : semver.maxSatisfying(versions, one.fetchSpec));
    return there ? [] : [`${name}.${versions ? ` It has ${versions.join(" and ")}.` : ""}`];
  });
}

async function prepare() {
  let config = await settings();
  if (!config.get("global") && config.localPrefix === "/" && process.cwd() !== "/") {
    add("--prefix", process.cwd());
    config = await settings();
  }
  // A cache of the person's own has what they put there, and SPT's lists would get in the way.
  if (!CACHE || ![CACHE, copyOfCache()].includes(config.get("cache"))) return;
  const [word, ...names] = config.parsedArgv.remain;
  const command = require(`${NPM}/lib/utils/cmd-list.js`).deref(word);
  const installs = ["install", "install-test"].includes(command);
  if (!installs && !["view", "pack", "outdated", "uninstall", "update", "exec"].includes(command)) return;
  const options = config.flat;
  const scopes = Object.keys(options).filter((key) => /^@.*:registry$/.test(key));
  // After the package of `npm view` come the fields to show. Other commands name what the project has already.
  const named = installs || command === "pack" ? names : command === "view" ? names.slice(0, 1) : [];
  // Only the registries of the named packages, but all if one is a folder or a file, which can need anything.
  const needed = named.map(asked).map((one) => one?.registry && (scopes.includes(`${one.scope}:registry`) ? `${one.scope}:registry` : "registry"));
  const all = !named.length || needed.includes(undefined) || needed.includes(false);
  if (!config.get("offline") && answers([...new Set((all ? ["registry", ...scopes] : needed).map((key) => options[key]))])) {
    process.env.npm_config_cache = ownCache();
    return;
  }
  const lists = JSON.parse(fs.readFileSync(`${HOME}/lists.json`, "utf8"));
  const missing = absent(named, lists);
  if (missing.length) {
    for (const one of missing) console.error(`SPT: This image does not have ${one}`);
    console.error(`${installs ? "Nothing was installed. " : ""}This lists what the image has:\n  spt-frontend-version --packages`);
    process.exit(1);
  }
  try {
    const cache = ownCache();
    await fill(cache, lists);
    process.env.npm_config_cache = cache;
  } catch (error) {
    console.error(`SPT: npm can't write into ${error.path ?? os.tmpdir()} (${error.code}), so it can't install a package by its name here. With --read-only, start the container with --tmpfs /tmp too.`);
  }
  // The lists have the addresses of npm's own registry.
  add("--offline", "--registry=https://registry.npmjs.org/", ...scopes.map((key) => `--${key}=https://registry.npmjs.org/`));
}

if (process.env[ASK]) ask(JSON.parse(process.env[ASK]));
else {
  prepare()
    .catch(() => {}) // npm says better what is wrong with its settings.
    .then(() => {
      process.argv[1] = `${NPM}/bin/npm-cli.js`;
      require(`${NPM}/lib/cli.js`)(process);
    });
}
