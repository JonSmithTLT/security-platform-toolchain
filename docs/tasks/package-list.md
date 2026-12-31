# List the packages in a build image

Find which version of a package the [build image](native-ci.md) contains, and
what changed between two builds. Run from Bash on Linux x86-64 with Docker. No
command here needs a network.

```bash
image=registry.internal/security-platform/spt-native-rocky8:latest
scanners=registry.internal/security-platform/spt-scanners:latest
```

The [scanners image](../../images/scanners/README.md) is needed only to read a saved
image that is not loaded, or a hand-kept list.

## Read the list that the image carries

The build image writes the sorted output of `rpm -qa` to
`/opt/spt/native-rpms.txt` when it is built. The preset runner copies it into
each job's evidence as `results/native-ci/raw/native-rpms.txt`. Read it from a
loaded image, compare it with `rpm` and look up some versions:

```bash
docker run --rm --network=none --entrypoint cat "$image" /opt/spt/native-rpms.txt > native-rpms.txt
docker run --rm --network=none --entrypoint rpm "$image" -qa | LC_ALL=C sort | diff - native-rpms.txt
grep -E '^(clang|gcc|valgrind)-[0-9]' native-rpms.txt
```

Expect `diff` to print nothing. Each line gives name, version, release and
architecture, for example `gcc-8.5.0-31.el8_10.x86_64`. The `gpg-pubkey` line
is Rocky's signing key, not a package. The list leaves out files that no RPM
installed: `/usr/local/bin/llvm-symbolizer` in the build image, and anything
that a [project image](native-build.md#make-a-project-image) adds with `pip`
or copies in. A project image made from the template rewrites the list, so it
includes the RPMs that the project image adds.

Beside it, `native-base.txt` names the base image that the build was given, and
`native-repos.txt` the repositories enabled for dnf. See
[Maintain the images without internet](offline-image-maintenance.md#rebuild-the-build-image).

## List a saved image without loading it

Syft in the scanners image reads the archive that `docker save` writes:

```bash
docker save -o native.tar "$image"
docker run --rm --network=none --user "$(id -u):$(id -g)" -v "$PWD:/target:ro" \
    --entrypoint syft "$scanners" docker-archive:/target/native.tar -o syft-table > packages.txt
head -4 packages.txt
```

The table gives name, version and type. On the build image it took about 10 s
and listed 230 RPM rows, one for each line of `native-rpms.txt`. Versions show
the epoch where a package has one, and no architecture. It also listed 7
`python` rows, such as `setuptools 39.2.0`, which belong to RPMs already in the
list. Check the TYPE column: the same name can belong to a Python package with
another version.

The image's [`run-sbom`](../../images/scanners/sbom/README.md) writes the same table, with a
job report:

```bash
results=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/results
mkdir -p "$results"
out=$(mktemp -d "$results/packages.XXXXXX")
docker run --rm --network=none --user "$(id -u):$(id -g)" -v "$PWD:/target:ro" -v "$out:/artifacts" \
    -e TARGET_REPO=docker-archive:/target/native.tar -e SBOM_FORMAT=syft-table "$scanners" run-sbom
grep -E '"status"|"exit_code"' "$out/job-report.json"
```

Expect `"status": "ok"` and `"exit_code": 0`, with the full table in
`$out/sbom/sbom.syft-table`. The job report has a `component_count` only for the
default `cyclonedx-json` format, which gave 238 for the same archive.

## Compare two builds

Keep `native-rpms.txt` of each build you deliver. Compare the previous list with
the new one:

```bash
diff previous/native-rpms.txt native-rpms.txt
```

Lines starting with `<` are only in the previous build, and lines starting with
`>` only in the new one. An upgraded package shows on both sides. `diff` exits 1
when the lists differ. Two tables from saved images compare the same way.

## Keep a list of the static libraries

Neither list sees a library that is linked into your own files. A static
library, or a shared library built from one, carries no package record. Syft
finds no packages in it. `run-sbom` reports `"status": "ok"` with
`"component_count": 0`, and Grype prints `No vulnerabilities found`. This does
not mean that the file contains no third-party code.

So keep a short list of the third-party libraries and their versions in each
project, by hand, in the form of a Conan `conanfile.txt`. The project needs no
Conan. Syft and Grype read the file, so the
[monthly check](vulnerability-check.md#check-the-libraries-you-link) can match
it. Change the list in the same commit as the library. Put it in a directory of
its own, for example `third-party/conanfile.txt`:

```text
# Third-party libraries linked into our programs.
[requires]
zlib/1.2.11
vendorsum/1.0
```

Check that Syft reads every entry:

```bash
docker run --rm --network=none --user "$(id -u):$(id -g)" -v "$PWD/third-party:/target:ro" \
    --entrypoint syft "$scanners" dir:/target -o syft-table
```

Expect one `conan` row for each entry. A library that public data does not
know, such as the sample project's `vendorsum`, is listed but can never match a
vulnerability.
