# scanners

**Bottom line:** one image that looks for secrets, known vulnerabilities and
installed packages in your code and images. Each check is one command, works
without internet and tells you by its exit code what it found.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-scanners:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user. Two of the checks also need [vulnerability data](#get-it) |
| **Network** | None to run it. Building the image needs internet |
| **Size** | 0.6 GB, or 210 MB to transfer |

## Use it for

| Command | Finds | Needs data |
|---|---|---|
| `run-secrets` | Keys, tokens and many passwords in a folder and its git history | No |
| `run-sbom` | The packages in a folder or an image | No |
| `run-osv-scanner` | Known vulnerabilities in lockfiles, such as `package-lock.json` | OSV |
| `run-image-scanner` | Known vulnerabilities in an image or a folder | Grype |

For bugs in your own C or C++ code, take [native-rocky8](native-rocky8.md).

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load scanners
```

Or build it, in minutes, with internet:

```bash
make scanners
```

`docker image ls | grep scanners` shows it when it is there.

**The vulnerability data is separate**, because it changes, and because it quotes
exploit code that can set off antivirus programs. The pack has it
[apart](../tasks/testing-pack.md#the-vulnerability-data). With internet, run the
[two fetch commands](../tasks/testing-pack.md#make-a-pack) in the repository and
use `data=$PWD/data-bundles/sources` instead. Import the Grype part once (a minute, 4.3 GB):

```bash
spt=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)
data=$spt/vulnerability-data
ls $data/grype-db/grype-db-manifest.json && mkdir -p $spt/grype-db &&
docker run -t --rm --network none --user "$(id -u):$(id -g)" \
    -v $data/grype-db:/in:ro -v $spt/grype-db:/grype-db \
    registry.internal/security-platform/spt-scanners:latest import-grype-db /in
```

## First run

This finds a false GitHub token, in seconds and without data.

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/scanners
mkdir -p $try/source $try/result
echo "token = 'ghp_$(echo spt | sha256sum | head -c 36)'" > $try/source/settings.py
docker run -t --rm --network none --user "$(id -u):$(id -g)" \
    -v "$try/source:/workspace:ro" -v "$try/result:/artifacts" \
    registry.internal/security-platform/spt-scanners:latest run-secrets ||
    echo "exit code: $?"
```

A good run finds the token, so it ends like this:

```text
1 POSSIBLE SECRET IN YOUR FILES
In your files
GitHub token  settings.py:1
...
exit code: 10
```

## Use it on your own work

Mount your project at `/workspace`, and make a new result folder for each check.
`-t` shows the steps and a summary. Leave it out in CI to get plain log lines:

```bash
cd MY_PROJECT
spt=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)
mkdir -p $spt/results/secrets
docker run -t --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD:/workspace:ro" -v $spt/results/secrets:/artifacts \
    registry.internal/security-platform/spt-scanners:latest run-secrets
```

For the other checks, change the last word, the result folder and add this:

| Check | Add before the image's name |
|---|---|
| `run-sbom` | Nothing |
| `run-osv-scanner` | `-v $spt/vulnerability-data/osv:/osv-db:ro`, or your `osv` folder |
| `run-image-scanner` | `-v $spt/grype-db:/grype-db:ro` |

To check an image, save it with `docker save -o my-image.tar MY_IMAGE`, mount
its folder with `-v "$PWD:/target:ro"`, and add
`-e IMAGE_SCAN_TARGET=docker-archive:/target/my-image.tar` for
`run-image-scanner`, or `-e TARGET_REPO=` with the same value for `run-sbom`.

## Read the result

| Exit code | Meaning |
|---|---|
| 0 | Nothing found. For `run-sbom`: the list is written |
| 10 | It scanned and found something. The job report is still `ok` or `partial`: findings are no error |
| 30 | Nothing found, but [not all scanned](../../images/scanners/README.md#what-a-scan-could-not-read) |
| 20 | It did not scan. `error.message` in `job-report.json` says why |
| Any other | It did not scan |

In CI, never treat 20 or 30 as clean. Known files go in a
[list](../../images/scanners/README.md#leave-files-out-on-purpose). The result folder has:

| File | What it has |
|---|---|
| `job-report.json` | The outcome and the counts |
| `logs/` | What was printed, with the place of each secret |
| `results/` | The full report of the tool |
| `sbom/` | The package list, from `run-sbom` |
| `results/CHECK/not-scanned.jsonl` | What it couldn't scan |

`run-image-scanner` gives 10 for almost every image, because it also counts
vulnerabilities without a fix. Look at `fixable` in the job report first.

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `Name the check to run after the image` | The command is missing | Put `run-secrets` or another command last |
| `nothing is mounted at /workspace` | The first `-v` is missing | Add `-v "$PWD:/workspace:ro"` |
| `Cannot write to ARTIFACTS_DIR` | Docker made the result folder, so it belongs to root | Remove it, run `mkdir -p` yourself and scan again |
| `no OSV database at /osv-db` | The OSV data isn't mounted | [Get it](#get-it) and add its `-v` line |
| `the vulnerability database is missing` | The Grype data isn't imported or mounted | The same |
| `more than 90 days ago, which is over the limit` | The Grype data is old | [Fetch a new one](../tasks/vulnerability-check.md#the-monthly-routine) |
| `error while creating mount source path` | Docker can't open your folder | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- A library that you compiled into your own program is invisible to these
  checks. [Keep a list by hand](../tasks/package-list.md#keep-a-list-of-the-static-libraries).
- `run-osv-scanner` needs a lockfile. C and C++ projects seldom have one, and
  then it exits 20.
- The results are only as new as the data.
- The secret scan finds known patterns, not every secret. It misses passwords that
  are easy to guess, and those in an address such as `postgres://user:password@host`,
  in XML and in `.netrc`. It reads `.zip` and `.tar.gz` files, but not `.tgz`, `.jar`
  or `.whl` files: unpack those first.

## More

- [Check a build image for fixes](../tasks/vulnerability-check.md) every month
- [List the packages of an image](../tasks/package-list.md) and compare two builds
- All settings: [run-secrets](../../images/scanners/secrets/README.md),
  [run-sbom](../../images/scanners/sbom/README.md),
  [run-osv-scanner](../../images/scanners/osv-scanner/README.md) and
  [run-image-scanner](../../images/scanners/image-scanner/README.md)
- [The recipe](../../images/scanners/README.md)
