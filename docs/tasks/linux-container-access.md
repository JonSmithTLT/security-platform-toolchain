# Check who can use transferred files on Linux

Run this check as the person who will use the files. The image account
`spt` is normally 1001:1001. A host user can have different IDs.
A user namespace can also translate matching numbers into different
host identities. Test the **actual launch flags on the receiving
filesystem**, including any filesystem used for persistent state.

## Compare the image default with a mapped launch

Use a trusted local image with `/bin/sh`, `id` and `cat`. The host needs
Python 3.12 and a local Docker or Podman engine. Use the [probe](../../scripts/check_runtime_mounts.py)
from the source tree or the folder that you received with the reader. Set `image` to
the verified tag. Set `SPT_WORK_DIR` to an existing writable directory
on the receiving filesystem. Select one engine.

```bash
work="${SPT_WORK_DIR:?Set SPT_WORK_DIR to a directory on the receiving filesystem}"
probe=(python3.12 scripts/check_runtime_mounts.py --parent "$work")

# Rootless Podman with a reader that uses 1001:1001
"${probe[@]}" --engine podman --mode image "$image" || echo "Check the image default"
"${probe[@]}" --engine podman --mode mapped "$image"
```

For a standard local Linux Docker daemon without user namespace remapping,
use the following pair in place of the Podman commands.

```bash
"${probe[@]}" --engine docker --mode image "$image" || echo "Check the image default"
"${probe[@]}" --engine docker --mode host "$image"
```

The probe disables networking and pulls. It overrides the entrypoint,
uses private temporary folders under the chosen directory and checks
a real file after each container exits. The first container reads a
private input and creates a 0600 output. The host checks numeric ownership
and edits the file. A second container reads the edit and updates that
same file. The host checks it again and deletes it. Only the temporary
mounts receive a private SELinux label. The parent directory, project and
real credentials are never mounted. A successful result includes
`owner_matches`, `reopened` and `deleted` set to true.
The check exercises filesystem access. Run an application-specific
job after it passes.

## Use the exact flags that passed

| Launch | Probe mode | Arguments immediately after `run` |
|---|---|---|
| Image default | `image` | No identity override |
| Rootless Podman, preserve the image's 1001 account | `mapped` | `--userns=keep-id:uid=1001,gid=1001` |
| Rootless Podman, use the host numbers in the container | `host` | `--userns=keep-id --user "$(id -u):$(id -g)"` |
| Standard Linux Docker, use the host numbers | `host` | `--user "$(id -u):$(id -g)"` |

Start with `mapped` for the reader on rootless Podman. Plain
`--userns=keep-id` and a numeric `--user` override alone can each
leave an image running under the wrong mapping. The [Podman user
namespace examples](https://docs.podman.io/en/latest/markdown/podman-run.1.html)
describe mapping the host caller to a particular container UID and GID.

For Docker, use [numeric IDs](https://docs.docker.com/engine/containers/run/#user)
only with a daemon and filesystem that support this mapping.
[Rootless Docker](https://docs.docker.com/engine/security/rootless/uid-gid-mapping/)
and [userns-remap](https://docs.docker.com/engine/security/userns-remap/)
translate IDs differently. Check `docker info` and use the local
administrator's mapping for those configurations. A remote engine mounts
paths on its own host. The probe assumes a local engine.

When adapting the [reader guide](ghidra-reader.md) to standard Linux
Docker, use `docker` for the engine, including `--engine docker` for
the builder. Export with `docker save -o reader.tar "$image"`, load
with `docker load -i reader.tar` and verify the supplied image ID.
Replace the Podman user namespace option in **each** run command with
the Docker host flags above, including MCP and verification. Keep
the read-only input and writable output mounts distinct. Only apply
[private relabeling](https://docs.docker.com/engine/storage/bind-mounts/#configure-the-selinux-label)
to directories dedicated to a single container at a time.

## Diagnose a failure

| Code | What to check |
|---|---|
| `INPUT_UNREADABLE` or `OUTPUT_UNWRITABLE` | Compare host and container IDs, engine mode, mount options, directory access and SELinux labeling. |
| `HOST_OWNER_MISMATCH` or `FILE_MODE_MISMATCH` | Verify numeric owners, group inheritance and mode support on this filesystem. |
| `REOPEN_FAILED` or `UPDATE_FAILED` | The replacement container could not reuse the host edit. Check the selected mapping and storage policy. |
| `USE_RECEIVING_USER` or `CONTAINER_ROOT` | Use the intended non-root operator and a supported non-root launch. |
| `CHECK_RUNTIME_IMAGE_AND_SHELL` or `CHECK_ENGINE_AND_HOST_PATH` | Check the engine, local image, available shell utilities, parent path and host access. |

Stop if the intended launch fails. Avoid recursive ownership changes,
broad write permissions and post-run repair as ways to pass this test.
Some applications also need a valid account name or writable home. Check
those with the real command. For an index service, use a disposable
project, build an index, remove the container, edit and delete an
expendable artifact as the host user, start a new container and prove it
reuses the index. Record the source revision and provider settings for
that separate test.
