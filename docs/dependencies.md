# Dependency updates

Keep the reviewed versions, the packaged files and the offline install in sync.
Check the files changed by a PR before deciding which verification applies.

## What runs automatically

[Dependabot](../.github/dependabot.yml) checks these locations weekly.

| Input | Routine PR limit | Review focus |
|---|---:|---|
| Frontend npm lock in `requirements/frontend/` | 5 | Check the resolved versions, peer requirements and the offline build. |
| CI wheels in `.github/ci/` | 1 | [Change the reader and search locks too](#update-the-ci-python-packages). |
| GitHub Actions | 5 | Verify the release and retain full commit pins. |
| Rocky base of the images that start from it, except `native-rocky8` | 1 | [Put the new digest in the other places too](#update-the-rocky-base). |

The npm and CI Python schedules apply a [seven-day cooldown](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference#cooldown)
to routine version updates. Security updates remain eligible immediately.
Review publication times for indirect changes and hand-generated locks too.
The schedule is separate from the merge gate.

The frontend uses lockfile-only updates. Minor and patch updates come in two
groups: Playwright, which also needs a [new browser image](../images/frontend-browser/README.md#change-the-version),
and everything else. A wildcard in the manifest can still admit a major
release, which comes as its own PR. The CI Python group also combines minor
and patch updates.

After a change of the frontend lock or the search lock, run `python3.12 scripts/package_guides.py --write`. It writes the new
versions into the [package](tasks/frontend-choose-packages.md) [guides](tasks/python-packages.md). The unit tests fail until then.

Dependabot ignores one platform move, which needs its own planned change:
Rocky Linux 9 or later for the images on Rocky Linux 8.

GitHub handles [security update PRs](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference#open-pull-requests-limit)
separately from the routine limits. Review indirect packages as well as
top-level pins. Upgrading a parent can be necessary when it constrains a
transitive version. Check Dockerfiles outside the table, downloaded binaries
and bundled data separately. The schedule does not cover every input.

## Update the Rocky base

[`images/tools-base/Dockerfile`](../images/tools-base/Dockerfile) pins the Rocky base of every image. The digest is the digest of the multi-platform index,
the one that `docker buildx imagetools inspect docker.io/library/rockylinux:8.10`
prints first. Do not pin the digest of one platform: Dependabot would then offer
the index as an update every week, although it holds the same image.

`git grep` for the old digest finds every place. Dependabot does not change
the [reader's profile](../catalog/versions/ghidra-reader.json), a guide, an example and a
test. The unit tests fail until the recipes and the test agree.

## Update the CI Python packages

The checks run with the versions that the images ship. So a change in
`.github/ci/requirements.txt` also needs:

1. the same version and hash in `requirements/ghidra/cp312/`, and the new SHA-256 of
   that lock in `python.lock_sha256` of the [reader's profile](../catalog/versions/ghidra-reader.json);
2. a [new search lock](#refresh-the-python-wheel-locks), with a `CUTOFF` that includes the release.

The unit tests fail until these agree.

## Update the packages of the protocol fuzzer

[`images/qa-protocol/requirements.txt`](../images/qa-protocol/requirements.txt) names boofuzz, scapy and every package that they
need, each with its version and the SHA-256 of its wheel. The build installs only these. Dependabot does not update the file, and the
weekly report compares only boofuzz and scapy. To update it:

1. Change the version. Take a release that is at least seven days old, unless it repairs a security fault.
2. Change the checksum: it is the one that PyPI shows for the wheel that fits CPython 3.12 on Linux x86-64. The name of that
   wheel can also say `abi3` or `none-any`.
3. For boofuzz or scapy, look for the old version with `git grep`, and change the places that name it as the version in the image.
4. Run `make qa-protocol`. A wrong checksum stops the build, and so does a package that is missing or does not fit the others.
5. Run [`qualify_qa.py`](../tests/containers/README.md) on the image. It takes about nine minutes.

## Weekly version report

Dependabot does not see every pin. The [version currency workflow](../.github/workflows/version-currency.yml)
runs every Monday and by hand. It runs [`scripts/version_currency.py`](../scripts/version_currency.py), which:

- reads each pin listed in [`.github/version-pins.json`](../.github/version-pins.json)
  from the file that holds it, and compares it with the newest upstream release
  (GitHub releases, PyPI, npm or the Node LTS list);
- lists the deliberate holds in [`.github/version-holds.json`](../.github/version-holds.json),
  each with a reason and a review-by date, and flags any hold past that date;
- writes the result to the job summary.

Pins are read from the build input itself. The browser image has no
pin for Playwright: it takes that version from the npm lock. The Notes column of the report shows such limits for each pin.

A hold with `below` caps the version: the report shows the pin as held
when only versions at or above the cap are newer. For PyPI it still reports
a newer version below the cap. For npm it does not check versions below the cap.
Node is compared by major version only. A pin at or above its cap needs attention.
A hold without `below` only records the reason: a pin that falls behind still
needs attention. An upstream answer that fails or looks wrong shows as "could not check".

To keep a pin back on purpose, such as one in a legacy image, give it a hold
with a reason, a review-by date and `below` set to the first version it must
not take. The issue then lists only real drift until the review date.

The scheduled run on `main` keeps one open issue, titled
"Version currency report", up to date. It closes the issue when nothing
needs attention. Only that job can write issues. Nothing else gets write access.

To add a pin, give its name, file, a pattern with one group that matches the
file exactly once, and its upstream source. Add a `note` if the report should
show a limit of that pin. To hold a pin, add a hold with
`pin`, `where`, `reason` and `review_by`, and name it in the pin's `hold`.
When a hold expires, renew it with a new reason and date, or lift it.
Run the report locally from the repository root (it needs network access):

```bash
python3 scripts/version_currency.py
```

## Refresh the Python wheel locks

[`scripts/lock_wheels.py`](../scripts/lock_wheels.py) resolves every `requirements/py3XX/*.in` group for
CPython on Rocky Linux 8 (glibc 2.28, x86-64). It writes one lock per group and
the ledger `requirements/py3XX-wheels.sha256`, which names one exact wheel and its
SHA-256 for every pin. It installs nothing and accepts wheels only, so no package code runs.

There is one group, `core-python`. The [`spt-search` image](../images/search/README.md)
holds all of it, and the [file jobs](tasks/file-jobs.md) use six of its packages.
Dependabot does not update it. When one of those six changes, raise the version of
the `reporting` component in the [file job catalog](../catalog/file-jobs.json).

In a `.in` file, write one package name per line, with version limits if you need them.
The script refuses options, URLs, paths and `@` references, because they could change
the index or the kind of file it accepts. It also refuses a name that ends like an
archive, such as `.whl` or `.tar.gz`, because the resolver can read it as a path.
Give a version cap a comment with its reason. The resolver already passes over
releases without a usable wheel, so a missing wheel is not a reason.

The script fixes the resolver version, the Python patch release and a cutoff date.
The same inputs give the same bytes, as long as PyPI still offers the same files.
To refresh them, use a connected Linux x86-64 host with Python 3.12. The script does
not pass proxy or certificate variables to the resolver, so the host must reach PyPI
directly.

1. Set `CUTOFF` to at least seven days ago. If a security fix is newer, name the
   package, its own cutoff and the advisory in `LATER`. The lock records both.
   The script refuses a name that no group pins.
2. Run `make python-wheel-locks`. If a group fails, no file changes.
3. Run `make python-wheel-locks-check`. It needs no network.
4. Read the lock diff for added packages and new majors. Check the pins for
   advisories, because GitHub does not scan these locks. Then install each group
   offline on the target.

The check compares the committed files with each other. Each lock header holds the
SHA-256 of its input and of its ledger rows. So the check finds:

- an input that changed after the locks were written, or another Python version,
  resolver version or cutoff in the script;
- a pin, a ledger row, a wheel name or a hash that was edited by hand;
- a line break other than LF or CRLF, or a missing last newline, in a lock or the ledger;
- a missing lock, a lock without an input, and a wheel that does not fit the target.

The check does not ask PyPI. It does not find:

- an edit that also updates the matching SHA-256 line in the lock header;
- a changed comment, an added blank line or another order of the pins in a lock;
- a pin with an advisory, or a hash that PyPI never published.

So a reviewer must not rely on the check. Generate the files again on your own Linux
host, from the branch, and compare them:

```bash
make python-wheel-locks
git status --short -- requirements/
```

The second command must print nothing. If it lists a file, find the reason before you
approve. A release that PyPI removed or yanked in the meantime is one possible reason.

## Before merging

1. Read the manifest and lock changes together. Check for unintended changes
   to platforms, engines, peer dependencies, registry hosts and integrity
   hashes. For overlapping lock changes, update the remaining PR against
   the new base after the first merge. Recheck the combined dependency tree,
   rerun CI and rebuild the cache from that exact lock.
2. Check the proposed dependency comparison and all [CI jobs](ci.md).
   Review results privately. Keep details out of public logs and comments.
3. For the frontend, use a clean build checkout on a connected Linux host.
   For native rootless Podman, set `export FRONTEND_ENGINE=podman` first.
   Run the following from the repository root.

   ```bash
   make frontend-npm-fetch
   make frontend-npm-verify
   make frontend-node-toolchain
   make frontend-npm-smoke
   git diff --exit-code -- requirements/frontend/
   ```

   The build uses the fetched data in the Docker context. The smoke
   installs with networking disabled. Follow the [frontend guide](tasks/frontend-packages.md)
   and exercise the changed tool on a small application. When changing
   Playwright, [rebuild the browser image](../images/frontend-browser/README.md#change-the-version).
4. After merge, verify the default-branch run and GitHub's current dependency
   graph. A green PR check alone does not establish the state of a release image.

## How the CI comparison works

For pull requests and merge groups, the repository contracts job compares the
event's base and head through [GitHub dependency review](https://docs.github.com/en/rest/dependency-graph/dependency-review).
It fails if GitHub reports any advisory on an added package version. A removal
alone passes. The job checks every response page and fails if the comparison
cannot be read. It uses read-only access and prints a generic result.

If GitHub CLI reports an HTTP status, the job prints only the numeric
status and guidance. For 401, 403 or 404, check dependency graph settings,
token access and the compared commits. For 429 or a 5xx response, wait for
the limit or outage to clear and retry. If there is no status, check runner
connectivity and GitHub CLI availability. Keep diagnostic output private.

For a review failure, open the PR's dependency review in **Files changed**
and inspect the proposed versions. Replace the affected version or update
the parent that selected it, then rerun the applicable checks. Keep the
investigation private.

An empty comparison passes. Unchanged packages, inputs GitHub cannot parse,
installed operating system packages and runtime behavior need separate review.
The comparison runs before checkout on the hosted runner. Push and manual
runs still execute the other repository contracts.

## Historical query examples

Use a non-installable inventory such as CycloneDX JSON when a test needs to
look up historical package versions. Keep the versions, document the lookup
semantics and test the actual readers. Leave real build, install and runtime
inputs in their normal dependency manifests. The gate has no path or
advisory exceptions.
