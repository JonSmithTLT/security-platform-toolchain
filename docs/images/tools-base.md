# tools-base

**Bottom line:** the Rocky Linux 8 starting point of every SPT image. You never
run it by itself. Build on it when you want to add a tool of your own that works
like the others.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-tools-base:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user |
| **Network** | Building it needs internet, or partly [a local mirror](../../images/tools-base/README.md#build) |
| **Size** | 0.3 GB, or 120 MB to transfer |

## Use it for

- A small tool image of your own, with Python 3.12, `git`, `jq` and `curl` ready
- The same user, start-up, log lines and job reports as SPT's images

For a C or C++ project, [extend native-rocky8](../tasks/native-build.md#make-a-project-image)
instead. This base has no compiler.

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load tools-base
```

Or build it, which takes a few minutes and needs internet:

```bash
make tools-base
```

`docker image ls | grep tools-base` shows it when it is there.

## Build on it

This makes an image with one small script, and runs it. It works without
internet.

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/tools-base
mkdir -p $try
cat > $try/hello.sh <<'END'
#!/bin/bash
source /usr/local/lib/spt/logging.sh
log_info "Hello from my tool, as user $(id -un)"
END
cat > $try/Dockerfile <<'END'
FROM registry.internal/security-platform/spt-tools-base:latest
COPY --chmod=0755 hello.sh /usr/local/bin/hello
CMD ["hello"]
END
docker build -t spt-try-tool:1 $try
docker run --rm --network none spt-try-tool:1
```

A good run ends like this:

```text
Hello from my tool, as user spt
```

To add a Rocky package, switch to root for that one step and back again:

```dockerfile
USER root
RUN spt-packages install my-tool PACKAGE
USER spt
```

It also takes Rocky's current fixes, and lists all packages in
`/opt/spt/my-tool-rpms.txt`. It needs Rocky's repositories or
[your site's copy](../tasks/offline-image-maintenance.md).

| You see | Why | Do this |
|---|---|---|
| `Could not resolve host` from `dnf` | The build has no internet | Give it your site's repository, as in the link above |
| `Permission denied` when writing | The image runs as `spt`, number 1001 | Write to `/tmp` or a mounted folder, and add `--user "$(id -u):$(id -g)"` |
| `No module named 'jsonschema'` with `python3 -I` | Rocky's Python leaves `/usr/local` out with `-I` | Install what you need in an environment of its own |

## Limits

- It is for x86-64 only, and has no `wget`, `unzip` or compiler.
- It is smaller than a full Rocky system. `git` is there without its Perl commands.

## More

- [What it contains](../../images/tools-base/README.md)
- [Rules for a new SPT image](../contributing/image-runtime.md): users, folders, logs and reports
- [Rebuild images without internet](../tasks/offline-image-maintenance.md)
