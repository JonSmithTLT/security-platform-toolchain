// Put the lists of versions into npm's cache, once in each container. In the image they would take 12 MB, because
// npm keeps each in a folder of its own, and here they take a part of a second.
const fs = require("node:fs");
const cacache = require("/usr/lib/node_modules/npm/node_modules/cacache");

// What npm asks for: a short list when it installs, and a full one for `npm view`. It finds only an answer to the same request.
const ACCEPT = ["application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*", "application/json"];
const LISTS = "/opt/spt-frontend/lists.json";
const cache = process.env.npm_config_cache;
const done = `${cache}/spt-lists`;

async function put(list) {
  const url = `https://registry.npmjs.org/${list.name.replace("/", "%2f")}`;
  for (const accept of ACCEPT) {
    // As npm's own make-fetch-happen stores an answer.
    const metadata = {
      time: Date.now(),
      url,
      reqHeaders: { accept },
      resHeaders: { "content-type": "application/json", date: new Date().toUTCString() },
      options: { compress: true },
    };
    await cacache.put(`${cache}/_cacache`, `make-fetch-happen:request-cache:${url}`, JSON.stringify(list), { metadata });
  }
}

exports.fill = async () => {
  if (!cache || !fs.existsSync(LISTS) || fs.existsSync(done)) return;
  const lists = JSON.parse(fs.readFileSync(LISTS, "utf8"));
  try {
    await Promise.all(lists.map(put));
    fs.writeFileSync(done, "");
  } catch (error) {
    // A cache that can't be written, such as in a container with --read-only. `npm ci` works without the lists.
    console.error(`SPT: npm can't write into ${cache} (${error.code}), so it can't install a package by its name here. Start the container without --read-only.`);
  }
};
if (require.main === module) exports.fill();
