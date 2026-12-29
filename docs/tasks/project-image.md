# Add your own packages and libraries to an image

**Bottom line:** one command makes an image of your own from an SPT image, with your package repositories, packages
and prebuilt libraries in it. What you chose is kept in one file in your project, so that the image can be made
again after an SPT update or by a colleague.

You need Docker 23 or later, Python 3.12 and the image [`native-rocky8`](../images/native-rocky8.md). Below, `SPT` stands for
the folder of the SPT repository, which is `~/spt` if you used the [SPT pack](testing-pack.md).

## If your project has a build image already

Let SPT look at it. This changes nothing:

```bash
cd MY_PROJECT
python3.12 SPT/scripts/spt project-image --compare our-build:latest
```

It names what your image has and SPT's lacks: the packages that somebody asked for, the libraries and headers that
belong to no package, the files for CMake and pkg-config, the libraries and headers of a package that somebody changed, and variables that name these folders. It ends
with the command that adds all of it:

```text
Packages that SPT's image lacks
  libpsl-devel openssl-devel perl

Libraries and headers that belong to no package
  /etc/ld.so.conf.d/acme.conf
  /opt/acme  2 .a, 3 .so, 10 .h

Variables
  ACME_LIBS=/opt/acme
...
    SPT/scripts/spt project-image \
        --dnf libpsl-devel openssl-devel perl \
        --copy our-build:latest:/etc/ld.so.conf.d/acme.conf \
        --copy our-build:latest:/opt/acme \
        --env ACME_LIBS=/opt/acme \
        --tag my-project-build:latest
```

Leave out what the build doesn't need, and run it. The libraries come to the same place as in your image, so CMake finds
them where it does today. Nothing is compiled again, and your image stays as it is. SPT refuses a `--tag` that one of your
images has already, unless it made that image itself.

## Make the image

In the folder of your project, with only the options that you need:

```bash
python3.12 SPT/scripts/spt project-image \
    --repo company.repo --ca company-ca.pem \
    --dnf openssl-devel git-core \
    --copy our-build:latest:/opt/vendor \
    --tag my-project-build:1
```

It takes about a minute, and depends on your mirror. Then build with the new name:

```bash
docker run --rm --init --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" \
    my-project-build:1 build -- ./build.sh
```

| Option | What it does |
|---|---|
| `--repo` | Your `.repo` file, a folder with some, or the address of a Rocky 8 mirror, the part before `/BaseOS/x86_64/os/`. dnf then uses only these, so it needs no internet. Give it again for another one |
| `--ca` | A certificate of your company, as a PEM file. dnf, curl and git in the image trust it |
| `--dnf` | Packages, or `.rpm` files. `/usr/include/openssl/ssl.h` asks for the package that has this file |
| `--copy` | `IMAGE:/opt/vendor` takes a folder or file out of an image, to the same place. `./vendor:/opt/vendor` takes one of this machine. A single file keeps its name |
| `--env` | A variable that your build reads, such as `VENDOR_ROOT=/opt/vendor` |
| `--tag` | The name of the new image. Without it, the name of the folder with `-build:latest` |
| `--base` | Another image to start from: `qa-native`, `qa-protocol`, or the name that one has in your registry |
| `--allow-unsigned` | Follow `gpgcheck=0` in your `.repo` file. Without it, every package from a repository needs a signature. An `.rpm` file that you name yourself doesn't |
| `--fresh` | Install the packages again, to get the newest |
| `--show` | Only print the Dockerfile |

- **A password stays out of the image, its history and Docker's build cache.** Write it into the `.repo` file. A certificate
  or key that the file names by a path on this machine is brought along in the same way. Other files in a folder that you
  give to `--repo`, such as packages, stay in the build cache, so keep no password there.
- **dnf inside the new image** still has the public repositories. To add a package later, run the command again.

## Make it again

The choices are in `spt-image.toml`. Commit it with your project. Then this makes the same image again, on the newest
SPT image of the machine:

```bash
python3.12 SPT/scripts/spt project-image
```

Options that you add are added to the file. To take something away, edit it. SPT writes the file again when you give
options, and your own comments in it are then lost. Give a second image a folder of its own:
`spt project-image docker/fuzzing`.

## What it checks

The new image is ready, but look at a line that starts with `Look at this`:

| It says | Do this |
|---|---|
| `needs libpsl.so.5, which the image doesn't have` | Add the package that it names, or copy the library too |
| `needs GLIBC_2.34, which is newer than what Rocky Linux 8 has` | Take the library that was made for Rocky or RHEL 8. One from a newer system won't load |
| `was made with -flto` | Link it with the same compiler, or get one without `-flto` |
| `is a link to ..., which is not in the image` | Copy the folder that the link leads to |
| `can't be read by an ordinary user` | Change its mode where it comes from |
| `Your packages replaced gcc` | Builds work. Before a [fuzz build](fuzz-build.md), [rebuild SPT's image](offline-image-maintenance.md) from the same mirror |

If the image can't be made, the error names every package that no repository has at once, and which repository did not
answer and why. An `.a` file does not say what else it needs, so a missing library for one shows only when your program is
linked.

## Fuzz with these libraries

- **Compile the fuzz build in your new image** and [pack it](fuzz-build.md#3-compile-and-pack). The package has the `.so`
  files in it, so `qa-native` needs no image of its own.
- **The fuzzer can't see into a prebuilt library.** It finds crashes there, but gets no help from its code. Compile a
  library that you want to fuzz from source.

## What is tested

[A check in CI](../../tests/containers/qualify_project_image.py) takes a changed library out of another image, and
compares what a program built with it prints. By hand, curl 8.11.1 was built with a changed zlib and nghttp2 as `.a`
and c-ares as `.so` out of another image, from the address of a mirror, and a harness that uses the
prebuilt `.so` file went through a short campaign in `qa-native`. Not tested: Podman, a Docker builder in a container, a mirror with a password, and a C++ library.
