// Write the list of versions of each package in the image, in the form in which npm gets it from a registry.
// `npm ci` stores only the packages, and `npm install NAME` asks for the list too. npm.cjs gives it these. A list has
// just the versions of the lockfiles, so npm never picks one that is not there.
// Usage: node npm-lists.cjs OUTPUT LOCKFILE... The first lockfile says which version a name alone means.
const fs = require("node:fs");

const COPIED = ["dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "bin", "engines", "os", "cpu", "libc", "hasInstallScript", "deprecated", "license"];
const [output, ...lockfiles] = process.argv.slice(2);
const lists = new Map();
for (const [i, lockfile] of lockfiles.entries()) {
  for (const [path, about] of Object.entries(JSON.parse(fs.readFileSync(lockfile, "utf8")).packages)) {
    const at = path.lastIndexOf("node_modules/");
    if (at < 0 || about.link) continue;
    const name = about.name ?? path.slice(at + "node_modules/".length);
    if (!lists.has(name)) lists.set(name, { name, "dist-tags": {}, versions: {} });
    const list = lists.get(name);
    // The copy at the top is the one that the lockfile gives an app.
    if (i === 0 && at === 0) list["dist-tags"].latest = about.version;
    list.versions[about.version] = {
      name,
      version: about.version,
      ...Object.fromEntries(COPIED.filter((key) => key in about).map((key) => [key, about[key]])),
      dist: { tarball: about.resolved, integrity: about.integrity },
    };
  }
}

// A package can name an optional neighbor in versions that the image lacks, while another package brings another version of it.
// npm installs that, and then refuses the lockfile that it wrote: it looks for the version that is not here. So the lists leave it out.
const semver = require("/usr/lib/node_modules/npm/node_modules/semver");
for (const list of lists.values()) {
  for (const about of Object.values(list.versions)) {
    const left = Object.entries(about.peerDependencies ?? {}).filter(([name, range]) => {
      const here = lists.get(name);
      return !about.peerDependenciesMeta?.[name]?.optional || !here || semver.maxSatisfying(Object.keys(here.versions), range);
    });
    if (about.peerDependencies) about.peerDependencies = Object.fromEntries(left);
  }
}

const parts = (version) => version.split(/[.-]/).map(Number);
const later = (a, b) => parts(a).reduce((found, part, i) => found || part - (parts(b)[i] ?? 0), 0);

for (const list of lists.values()) list["dist-tags"].latest ??= Object.keys(list.versions).sort(later).at(-1);
const sorted = [...lists.values()].sort((a, b) => (a.name < b.name ? -1 : 1));
fs.writeFileSync(output, JSON.stringify(sorted) + "\n");
console.log(`${sorted.length} lists`);
