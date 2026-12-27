# Give the images the name of your own registry

**Bottom line:** one command gives SPT's images on this machine a second name, such as
`registry.example.com/security/spt-search`, and keeps it up to date. People and agents that look under the
name of your registry then find them. SPT's own name stays, so every guide and command works as before.

## Look what is here

SPT's own name for its images, `registry.internal/security-platform/spt-NAME`, is only a local name. There is no such
server. In the SPT repository, which a pack puts in `~/spt`:

```bash
python3.12 scripts/spt images
```

```text
SPT's images here are named registry.internal/security-platform/spt-NAME:TAG

  scanners                 2.0.0, latest
  search                   2.0.0, latest
...
```

It also names images that look like SPT's and have another name. This finds them on any machine with Docker, whatever
comes before `spt-`:

```bash
docker image ls | grep spt- || echo "No SPT image is here"
```

## Give them a second name

Take what comes before `/spt-NAME`, in small letters:

```bash
python3.12 scripts/spt images --name registry.example.com/security
```

- **Nothing is copied or sent.** The second name points to the same images and takes no space.
- **It goes along** when you load a pack, build with `make`, or move to another version and back. After
  a `docker tag` of your own, run `scripts/spt images` once more.
- **It is one setting for this machine and your user**, in `~/.config/spt/image-name.json`. `latest` and the versions
  get the second name, and tags of your own do not.
- **Another name** replaces it. `--name none` takes it away. An image never loses its last name.

The last part of `spt init`, which shows how to start, then has the second name in its commands. A command that runs
in a container cannot see this setting. Add `-e SPT_IMAGES=registry.example.com/security` to a fuzzing job
or a Ghidra export, and the commands that they print for a replay or for filling gaps have your name too. Without it they have
SPT's own name, which works as well.

## Share them through your registry

After the command above, push the images that others need:

```bash
docker push registry.example.com/security/spt-search:latest
```

On the other machine, pull it and run the same `spt images --name` there. An image that came with only
your registry's name gets SPT's own one too, so the guides work.

When you pull a newer one later, SPT's name stays on the image that you had. Run `spt images`. It prints the
`docker tag` command that lets SPT use the new one.

## When something goes wrong

| You see | Do this |
|---|---|
| `These are two different images` | You pulled or tagged another image under the second name. SPT replaces neither. Run one of the two `docker tag` commands that it prints |
| `The always-running servers are set to` | The servers were set up with the second name. Run the setup that it names first, or they would lose their image |
| `can't be the beginning of an image name` | Give only what comes before `/spt-NAME`: small letters, no tag and no `/` at the end |
| `image-name.json is damaged` | Delete that file and give the name again |
| `it still takes space, because you also named it` | `spt-version remove` took SPT's names away, but you gave that image one more by hand. Remove it with `docker image rm` and that name |
