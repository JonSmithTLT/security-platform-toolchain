# Use your own Ghidra in the image

**Bottom line:** one command takes the Ghidra zip that you have and puts it into
the SPT image that you have. It downloads nothing. It makes a new image next to
the old one, tries it on a small program and on your Ghidra Server, and tells you
what works.

## Do it

You need Docker, Python 3.12, the loaded `ghidra-reader` image, and about 6 GB of
free space. Type `spt`, choose [`Replace Ghidra`](menu.md#replace-ghidra) and
pick your zip. Or give the path yourself, in the repository folder:

```bash
python3.12 scripts/spt replace-ghidra PATH_TO_GHIDRA.zip
```

It takes about a minute, or two if it has to try again without plugins. A good run
ends like this:

```text
-- Ghidra 12.1.4 is in a new image --------------------------------------------
...
  + Read what a program is
  + Analyze a program
  + Export everything, with C code
  + Answer an agent's questions
  + Sign in to your Ghidra Server ghidra.example. The account sees 4 repositories
  ! SPT's own part for agents was made for Ghidra 12.2. Whether it works with 12.1.4 was tried just now, and the lines
    above say so.
```

Nothing uses the new image yet. In a terminal, SPT now asks whether it shall use it from now on. Yes gives the image
the name that all commands of SPT use, starts `spt-ghidra` again with it, and asks that server a question. If it gave
an answer before and gives none now, SPT goes back to the old image by itself.

A script is not asked. `spt replace-ghidra --use 12.1.4` does the same later, and `spt replace-ghidra --back` goes back to
the Ghidra before the last change. SPT keeps that image under another name. An image with a replaced
Ghidra takes about 1.5 GB more space, because the old Ghidra stays in a layer below.

## What you can give it

- A zip or tar of Ghidra, or its unpacked folder. The name doesn't matter, and
  neither does a folder around it. A zip that holds the Ghidra zip works too.
- An official release, or one that your team packed again with plugins.
- One made on Windows. The official zip has the Linux programs too.

**The checksum** is not compared with anything, because a package that
somebody changed has none to compare with. SPT prints it, keeps it in the
image, and says whether it is an official release that it knows.

**Plugins** in the package's `Ghidra/Extensions` stay in. If a part of the new
image does not work, SPT tries once more without them, and keeps that image if
it is better. To leave them out from the start, add `--without-plugins`. Plugins that you
installed in Ghidra's window are in your home folder, so they are not in the package.

The try-out shows that SPT works with the plugins in place. It does not try what a
plugin itself does. Analysis, scripts and exports load plugins. The server for agents
does not load their code, so for agents a plugin's work is there only if it is already
saved in the project.

## What stays the same

Only Ghidra changes. Java, the MCP extension and its bridge are those of the
SPT image. The extension is made for one Ghidra release, so with another one you
always see the warning above. It is a warning only: Ghidra itself does not refuse the
extension here, and the try-out shows whether the two fit.

| Ghidra | With the extension of this image (7.1.0) |
|---|---|
| 12.1.2, 12.1.3, 12.1.4, 12.2 | Everything in the try-out works |
| 12.0, 12.0.4 | Everything in the try-out works. The agents' tool `field_accesses` does not find functions that reach a struct through a typed pointer, and then answers `unknown`. An export has those uses |
| 12.1 | No C code. Its decompiler needs a newer Linux than Rocky 8. Take 12.1.2 or later |
| 11.4.3 and older | The command refuses it before it changes anything, and names 12.0.4 instead. With 11.4.3, agents still get answers from existing projects and servers. `analyze`, `describe`, `run-script` and `export-verbose` don't work, because it can't run scripts with Java 25 |
| 12.0 with an image of SPT 1.0 | The try-out works, but agents and `repositories` cannot sign in to a Ghidra Server: `CONNECTION_FAILED`, and `NoClassDefFoundError: generic/hash/HashUtilities` in the log. Take 12.0.4 |
| Newer than 12.2 | Not tested. If it needs a newer Java than the image has, the command stops and says so |

On a larger test, 12.0 and 12.1.4 found the same 7,078 struct fields and 50 uses as
12.2. The one difference: they also show an `unsigned char` array as text, next to its
bytes. 12.1.4 was also tested against a Ghidra Server of its own version: all 21 tools
for agents gave the right answers. 12.0.4 was tested against a 12.0.4 server in the same
way: it connects, exports and recovers from crashes, and only the `field_accesses`
question above stayed `unknown`. It also read and exported programs of servers of version 10 and 11.

## Before you use it with a Ghidra Server

Take a Ghidra that can connect to it:

| Your server | Ghidra for the image |
|---|---|
| 12.1 or newer | None. The 12.2 that the image has connects to it |
| 9.0 to 12.0.4 | 12.0.4, not the older version of the server. SPT needs 12.0 or newer for exports |

If [SPT keeps a login](ghidra-server.md#where-the-login-is-kept) for your server, the command
signs in once with the new image and lists the repositories, which changes nothing there. If
that fails, it says why, and the new image stays. A server that is switched off is such a
reason too. With `--without-server` it leaves the server alone. It tries only the login with
the usual name, not one that you stored with `--name`, and only from Docker's usual network.
If your server needs another one, the sign-in fails here although the login is right.

To try it again later:

```bash
docker run --rm --user "$(id -u):60999" -v "spt-ghidra-$(id -u):/run/spt:ro" \
    registry.internal/security-platform/spt-ghidra-reader:ghidra-VERSION repositories
```

A Ghidra before 12.2 does not check who issued the server's certificate unless you give SPT
that certificate, `ca.crt`. With 12.2 that check is always on. A server from before 12.0.3 also needs
[a certificate that names its host](ghidra-server.md#an-older-server).

An export
that stopped halfway has to finish with the image that started it.

## Read the result

| Exit code | Meaning |
|---|---|
| 0 | The image is there and every part works |
| 3 | The image is there, and at least one part doesn't work or it can't sign in to your Ghidra Server. The output says which and why |
| 1 | There is no new image. The one you have did not change |
| 2 | The command has a word that SPT does not know |
| 130 | You stopped it. Nothing is left behind, except the new image if it was ready. Then the output names it |

`--json` prints [an answer](answers.md) for a program. A part that doesn't work is a gap, and so is
a failed sign-in, `SERVER_SIGN_IN_FAILED`. `data` has `image`, `ghidra`, `parts`, `server` and
`warnings`. `server` is `null` when none was tried, and else its `code` has the reason. `docker run --rm IMAGE doctor` shows
later which Ghidra an image has, under `replaced`, with the same warnings.

## When it goes wrong

| You see | Do this |
|---|---|
| `is too old for SPT` | Take the zip of Ghidra 12.0.4, or a newer one. Nothing was changed |
| `there is no Ghidra in the package` | The package must have the folder `Ghidra` with `application.properties` in it. A source archive from GitHub does not work |
| `not a whole zip or tar archive` | Copy the file again |
| `is from before this command` | Load the `ghidra-reader` image that belongs to this SPT version |
| `the zip has a password` or `a compression that Python cannot read` | Unpack it yourself, and give the command the folder |
| `needs Java` | That Ghidra needs a newer SPT image, with a newer Java |
| `No space left on device` | Free some space. `docker builder prune` removes what earlier builds left |
