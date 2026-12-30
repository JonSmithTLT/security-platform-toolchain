# search

**Bottom line:** lets Claude Code and Codex search your code, your documents and
the programs that you exported from Ghidra, and shows how they connect. You set
it up once, and Docker keeps it running.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-search:latest` |
| **Needs** | Docker 25 or later with Compose, on Linux x86-64 or in WSL on Windows. Access to Docker for your own user. Python 3.12 |
| **Network** | None to run it. It answers only on your own machine. Building the image needs internet |
| **Size** | 0.4 GB, or 140 MB to transfer |

## Use it for

- Asking an agent where something is, with the commit, file and line as proof
- Finding the source of a function in a program without symbols, and the documents that name it
- Tracing which code changes a field of a C struct, and under which conditions

To export a program, or read your Ghidra Server, add [ghidra-reader](ghidra-reader.md).

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load search
```

Or build it, in minutes, with internet:

```bash
make search
```

`docker image ls | grep spt-search` shows it when it is there.

## First run

This starts the servers for a small sample, asks where a function is, and removes
them again, in about 20 seconds. It needs `git` and `jq`, and leaves a setup that
you already have alone. Paste it in the repository folder, which is
`~/spt` if you used the [SPT pack](../tasks/testing-pack.md#load-it).

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/search
mkdir -p $try/projects/sample $try/documents $try/exports
cp -Ru --backup=numbered examples/native-ci/. $try/projects/sample
git -C $try/projects/sample init -q
git -C $try/projects/sample add .
git -C $try/projects/sample -c user.name=me -c user.email=me@localhost commit -qm first --allow-empty
echo 'Call `sum_gcc_major()` to see which GCC built the program.' > $try/documents/notes.md
(
# Stop the servers at the end, also when something fails or you press Ctrl-C.
trap "docker compose --project-directory $try/settings down > /dev/null 2>&1" EXIT
python3.12 mcp-servers/setup.py --no-clients --home $try/settings \
    --projects $try/projects --documents $try/documents --exports $try/exports \
    --source-port 8821 --search-port 8823
sleep 10
curl -s --noproxy '*' -H 'Content-Type: application/json' \
    -H "Authorization: $(jq -r .Authorization $try/settings/headers.json)" \
    -d '{"query": "sum_gcc_major"}' http://127.0.0.1:8823/v1/search |
    jq -r '.data.hits[0] | "\(.name) is in \(.path), line \(.line)",
        (.links[] | "\(.certainty) link to \(.where)")'
)
```

A good run finds the function, and the document that names it:

```text
sum_gcc_major is in sum.c, line 5
likely link to notes.md:1
```

## Use it on your own work

**1. Set it up once**, in the repository folder. `~/code` is the folder that
**contains** your Git checkouts, at least one. Agents can read every commit in all of them.

```bash
python3.12 mcp-servers/setup.py --projects ~/code
```

This also adds the servers to Claude Code and Codex, if they are on the same
machine. **If you use the Claude app on Windows** and SPT in WSL, follow
[Clients on Windows](../tasks/mcp-servers.md#clients-on-windows). The setup prints
a text to paste into the app, unless WSL has a `claude` command too.

**2. Add what you want to find:**

| To search | Do this |
|---|---|
| A Git repository | Clone it into `~/code`. Only commits are searched |
| Documents | Put them in `documents` of [SPT's folder](README.md#where-your-files-go), as Markdown, HTML or text |
| A program | [Export it from Ghidra](ghidra-reader.md#use-it-on-your-own-work). It lands in the right folder |

The server finds them by itself, small ones within about 15 seconds.

**3. Ask in a new session**, for example: "Use spt-search to find where the
sensor value is read, and which document describes it."

## Read the result

The agent gets each hit with its place and its links. Every link says how sure it is:

| Certainty | Meaning |
|---|---|
| `strong` | Two separate things agree, or a longer text that nothing else has |
| `likely` | One thing says so, and nothing else fits as well |
| `possible` | Something else fits too. Check it first |

`python3.12 mcp-servers/status.py` shows whether the servers are well and [what they
do now](../tasks/server-status.md). The setup ends with exit code 0, or with 1
and the reason.

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `There is no image` | The image isn't loaded, or has another tag | Load it, or give its name with `--image` |
| `port is already allocated` | Another program has it. If it is SPT itself, the setup says so before it starts anything | Choose others with `--source-port` and `--search-port` |
| `There is no folder`, or `No folder directly in` | `--projects` is wrong, or has no Git checkout in it | Clone your project into it first |
| `Claude Code: not found here` | It isn't on this machine, or runs on Windows | Follow what the setup prints below it |
| A client has no SPT servers | Its entry or the servers | `python3.12 mcp-servers/status.py` says how to repair it |
| A repository, document or program is missing | It isn't committed, isn't finished or can't be read | Ask the agent for `collection_status` |
| `The index is missing, damaged` | For example, a disk error | [Make it again](../tasks/program-search.md#use-it-without-a-server) |
| The servers stop with WSL | Windows stopped WSL | [Keep WSL running](../tasks/mcp-servers.md#clients-on-windows) |
| `Docker cannot open` | It is often on a network drive | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- It finds words, names, numbers and addresses, not meanings.
- PDF and Word files aren't read.
- A link doesn't prove that a program was built from that commit.
- Not tested: the steps for Windows clients, Docker Desktop, rootless Docker and
  SELinux in enforcing mode.

## More

- [Everything about the servers](../tasks/mcp-servers.md), and how to [add your Ghidra Server](../tasks/mcp-servers.md#add-your-ghidra-server)
- [How search and links work](../tasks/program-search.md), also from a script
- [Trace a field, a condition or a call](../tasks/source-trace.md)
- [Line history](../tasks/source-history.md)
- [Python packages](../tasks/python-packages.md)
- [The recipe](../../images/search/README.md)
