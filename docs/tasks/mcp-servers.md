# Keep the MCP servers running

Set this up once. SPT's MCP servers then run all the time, and Codex and
Claude Code find them in every session. Docker starts a server again after a
crash and after a reboot. Agents need no access to Docker.

| Server | Address | What agents can do |
|---|---|---|
| `spt-source` | `http://127.0.0.1:8801/mcp` | Find exact text in your Git repositories, and [trace C fields, conditions and calls](source-trace.md), with commit, file and line |
| `spt-ghidra` | `http://127.0.0.1:8802/mcp` | [Research saved programs](ghidra-research.md) on your Ghidra Server. Only if you [add it](#add-your-ghidra-server) |
| `spt-search` | `http://127.0.0.1:8803/mcp` | [Search programs exported from Ghidra, your repositories and your documents together](program-search.md), with links between them |

## Set it up

You need Linux x86-64, Docker 25 or later with Compose, Python 3.12, and access
to Docker for your own user. The servers are in
the `spt-search` image. Build it, or load it and give its name with `--image`.

```bash
make search
python3.12 mcp-servers/setup.py --projects ~/code
```

`--projects` is the folder that **contains** your checkouts, in it or up to three
folders deeper, such as `PROJECT/CHECKOUT` or `PROJECT/BRANCH/CHECKOUT`. That path is
the name of the checkout for the tools, and its last part is enough if no other checkout has it. A new checkout
shows up by itself. Agents can read every committed file in all of them,
old commits and all branches included, so choose a folder that holds only what they may see.
They also read files that you have not committed yet, except those that `.gitignore` names, edits that you told Git to overlook, and files that look as if they
hold a password or a key, such as `.env`, `id_rsa` or `secrets.json`. That is a guess by the name, so put such files into `.gitignore`. [Search a branch or your edits](#search-a-branch-or-your-edits) says more.
Only a trace also uses a `compile_commands.json` that it finds in the checkout.

The setup also makes `exports` in [SPT's folder](../images/README.md#where-your-files-go). Full Ghidra exports that you put there
become searchable by themselves. `--exports` names another folder. In the same
way it makes `documents` there for text documents, and `--documents` names another.

The setup:

1. makes a token and keeps it with the settings in `~/.config/spt-mcp`, which
   only you can read. The search index is there too, in `index`;
2. adds the servers to Claude Code and Codex, if they are installed.
   [How a client connects](#how-a-client-connects) says what the entries do.
   No client holds the token;
3. starts the servers as your own user, with both folders read-only, each one by itself;
4. asks each server a real question through each entry, as the client will. For
   `spt-ghidra` this needs the Ghidra Server too. The setup names every server that
   answered, and says what is wrong with the others.

The clients come before the servers, so that they are right even if Docker cannot
start a server.

The setup says which Claude Code and Codex it set up, and in which settings
folder. [Several of them, or a wrapper](#several-claude-codes-or-codexes-or-a-wrapper)
says how to choose others.

Start a new Codex or Claude Code session and ask it to list the repositories and the Ghidra programs.
With `--no-clients` the setup leaves both clients alone. If a client already
has an entry of your own with the name of one of these servers that leads elsewhere, such as to an old port, the setup does not
change it. It says where the entry leads and how to remove it. With `--replace-entries` it replaces that one too. The servers and the other client are still set up, but the exit status
is 3. It is also 3 when [some servers work and others do not](#one-server-does-not-start), and 1 when none is set up. What you add to the entries of the setup, such as a timeout, stays, unless
Claude Code refuses it. Then the setup says so and writes the entry without
your additions.

An entry with the name and the address of one of these servers, but with another
token or none, is replaced: such as one that SPT 1.0 wrote, or that somebody typed.

## How a client connects

Claude Code and Codex start a small program, `connect.py` in the settings folder,
once for each server and session. It passes the questions on to the server that Docker
keeps running, and reads the token and the port from its folder for each one. So:

- a new token or another port needs no change in a client, and no new session;
- a proxy that your shell names is never asked for the address on this machine;
- a server that cannot be reached does not disappear. The client then has one tool,
  `spt_connection_problem`, that says what is wrong and which command shows the repair.
  When the server is back, calling that tool brings the others back. If they do not
  show up, start a new session.

`python3.12 mcp-servers/status.py` tries the entry of every client that a setup wrote
to, and of the ones that your shell finds. It also names entries that lead an agent
to a wrong place, such as an old port, or an entry of one project that hides SPT's.

To repair any of it with one key, type `spt` and choose [`Is everything OK?`](menu.md#repair-spt).
Or run the setup again without options. It keeps your settings and
the token. If the servers run from a setup with another `HOME`, it uses that one, so
that there is one token. To repair only the clients, without Docker and without a
restart of the servers:

```bash
python3.12 mcp-servers/setup.py --clients-only
```

### One server does not start

A server that cannot start does not stop the others. The setup says for each one whether it answered a question, and why not:

```text
Running, and started again by Docker when needed:
  spt-source  http://127.0.0.1:8801/mcp
  spt-search  http://127.0.0.1:8803/mcp
spt-ghidra: NOT working: There is no image site/reader:1 on this machine. ...
After the repair, run this again. It leaves spt-source and spt-search alone and keeps your settings and the token.
```

This goes for a missing image, a missing login or one that the Ghidra Server refuses, a folder that is gone or that Docker cannot open, and a server that ends
at once. Repair what it names and run `setup.py` again without options. Servers that run with the same settings are not
started again. A folder that you name now and that is not there still stops the setup, before it changes anything.

**A port that another program has:** the setup takes a free one, 10 or more higher, says so and keeps it. SPT's entries in Claude Code
and Codex follow by themselves. These do not, and need the new address: [clients on Windows](#clients-on-windows), a site or a script, and an entry that you typed. If the
server ran before and the setup knows of such an entry, or SPT runs in WSL, it asks first. Without a terminal it then
leaves that server out and says why. It cannot know of a site. A port that you give with `--source-port`, `--search-port` or `--ghidra-port`
is not changed by that setup: if it is taken, the setup says so, and a server that ran on another port goes on there.

### Two setups on one machine

A setup with another `HOME` or `--home` has a folder, a token and servers of its own. One is enough for you, and with two a client
can end up with the wrong one. So the setup looks for others of yours:

- **They have the ports.** It says that the ports are in use by SPT itself, which setup has them, and which client uses that one. It asks whether to
  stop those servers. Without a terminal it stops before it changes anything, and names two ways on: `--home FOLDER` goes on
  with the setup that runs, and `--stop-others` replaces it. Do not take other ports.
- **They run on other ports.** At its end it shows them, with their ports and clients, and asks whether to stop each one.

It never stops a setup without a yes or `--stop-others`. The folder of one that was stopped stays, with its settings and token, so
`setup.py --home FOLDER` starts it again. Only the servers of the [search example](../images/search.md) that were left running are
taken away without a question. `spt servers` shows other setups too.

### Ask from a shell

The same program asks a server without a client, and prints what the tool answers. You and an agent need no token for it:

```bash
python3.12 ~/.config/spt-mcp/connect.py spt-source tools
python3.12 ~/.config/spt-mcp/connect.py spt-source tools list_repositories
python3.12 ~/.config/spt-mcp/connect.py spt-source list_repositories
```

`tools` prints the names of the tools, and with a name what that one takes. The arguments of a tool are one JSON object after its name, such as
`'{"repository": "NAME"}'`. The exit code is 0 for an answer, 1 when there is none or the server refuses, and 2 for a wrong
command. The setup installs a skill that tells an agent to ask this way when its tools are missing.

### After a reboot

Docker must start at boot, or nothing comes back after a reboot. Check with
`systemctl is-enabled docker`. Docker Desktop has its own setting for this and
starts when you sign in. A WSL distribution without systemd can start Docker with
the `command` setting under `[boot]` in `/etc/wsl.conf`.

Docker can print `Your kernel does not support swap limit capabilities` while
it starts the servers. This is harmless: the memory limit of the servers then
does not count swap.

## Several Claude Codes or Codexes, or a wrapper

The setup takes the `claude` and `codex` that your shell finds first. You may
start others, such as a second install, or a wrapper: a program that starts the
real one with settings of its own. The setup names the commands that it did not
use and whose name contains `claude` or `codex` as a word, such as `team-claude`.
It cannot know a wrapper with any other name.

Choose with `--claude` and `--codex`. Each takes the command that you type, a
program with its path, or the settings folder. An alias or a function of your
shell does not work: give the program that it starts. This example uses the
folders that both clients have by default:

```bash
python3.12 mcp-servers/setup.py --projects ~/code --claude ~/.claude --codex ~/.codex
```

Later setups keep the choice, in `~/.config/spt-mcp/clients.json`. `--claude claude`
goes back to the first one on your `PATH`. `spt init` asks, and takes the same options.

To find the settings folder, the setup asks the command itself. Claude Code has
no question for that, so the setup adds an entry `spt-setup-check` and removes it
at once. Codex says it in `codex doctor`. If a command does not say it, name the
folder. A command that you chose is not set up without it, and the setup warns
about any other.

A client that an earlier setup set up keeps its entries, and they go on working. To remove them, run `claude mcp remove --scope user spt-source` with
that client, and the same for `spt-search` and `spt-ghidra`. For Codex the command is
`codex mcp remove spt-source`.

Codex reads skills from `.agents/skills` in the home folder, with every settings
folder. If a wrapper gives Codex another home folder, copy the folders of
`~/.agents/skills` to it yourself.

## Skills and agents that come with it

The setup also installs SPT's skills and agents for you, in each client that it
sets up. They work in all your repositories. With another settings folder, that
folder takes the place of `~/.claude` or `~/.codex`.

| | Claude Code | Codex |
|---|---|---|
| Every folder of [`skills/`](../../skills) | `~/.claude/skills` | `~/.agents/skills` |
| Every file of [`agents/`](../../agents) | `~/.claude/agents` | `~/.codex/agents` |

| Name | For | Needs |
|---|---|---|
| Skill `spt-reverse-engineer-binary` and agent `spt-reverse-engineer` | [Questions about compiled programs](ghidra-research.md) | `spt-ghidra` or a full export |
| Skill `spt-research-program-source-and-documents` and agent `spt-researcher` | [Questions that need programs, source and documents together](program-search.md) | `spt-search`. `spt-source` for tracing C code |
| Skill `spt-review-c-code-for-security` and agent `spt-c-security-reviewer` | Security reviews of C code and C changes | `spt-source` helps, but it works without |
| Skill `spt-ask-without-mcp` | Any of these questions [when the client has no connection](#ask-from-a-shell) | The servers |
| Skill `spt-triage-fuzz-crashes` | [What a fuzzing job found](crash-key.md): which bugs, in which order, and whether a fix works | The image of the job, `qa-native` or `qa-protocol`, to replay. For `qa-protocol` this repository too |
| Skill `spt-write-protocol-fuzz-campaign` | [Campaign scripts for `qa-protocol`](qa-rocky8.md#campaign-scripts) | The `qa-protocol` image, to run them |

Claude Code picks an agent by its description. Codex starts one when you ask for
it by name, or when a skill says so. Run the setup again to update them. A file
that you changed, or that you had before, is left alone, and the setup says so when
it differs. To get SPT's version, move yours away and run the setup again. A small
file `.spt-installed-*.json` in each folder tells the setup which files are its own.
`--no-clients` installs none.

For Claude Code on Windows, copy the folders `skills` and `agents` of this checkout
into `%USERPROFILE%\.claude` yourself.

## Clients on Windows

When SPT runs in WSL and Claude Code on Windows, the setup does not find Claude
Code. It then prints two ways to add the servers there, with your own names and
folders filled in. Windows reaches servers in WSL at the same address.

**In the Claude desktop app:** start a local session in the Code tab and paste
the text that the setup prints. Claude then adds the servers to `.claude.json` in
your Windows home folder, which the app reads. Quit the app, open it again and
start a new session.

**In PowerShell**, if you have the `claude` command. The desktop app does not
bring it; `irm https://claude.ai/install.ps1 | iex` installs it.

```powershell
$env:Path += ";$env:USERPROFILE\.local\bin"
$t = wsl.exe -d 'NAME' -u 'YOU' -- cat '/home/YOU/.config/spt-mcp/token'
claude mcp add --transport http --scope user spt-source http://127.0.0.1:8801/mcp --header "Authorization: Bearer $t"
claude mcp add --transport http --scope user spt-search http://127.0.0.1:8803/mcp --header "Authorization: Bearer $t"
claude mcp list
```

Both ways keep a copy of the token in your settings on Windows. After
`--new-token`, or with another port, paste the new text in the app again. In
PowerShell, first run `claude mcp remove --scope user` with each name. After you
[add your Ghidra Server](#add-your-ghidra-server), the text and the commands of
the setup have `spt-ghidra` too, so use them again in the same way.

For Codex on Windows, add this to `%USERPROFILE%\.codex\config.toml`, and the
same for `spt-search` with port 8803 and, if you have it, `spt-ghidra` with 8802:

```toml
[mcp_servers.spt-source]
url = "http://127.0.0.1:8801/mcp"
http_headers = { "Authorization" = "Bearer THE-TOKEN" }
tool_timeout_sec = 120
```

**Keep WSL running.** With Docker Desktop the servers run as long as Docker
Desktop does. With Docker installed inside your WSL distribution, Windows stops
the distribution about 15 seconds after you close its last window, and the
servers with it. To prevent that, put this in `%USERPROFILE%\.wslconfig` and run
`wsl --shutdown` once:

```ini
[general]
instanceIdleTimeout=-1
```

After you start Windows, that distribution still has to be started once, for
example by opening a window of it.

## Add your Ghidra Server

You need the image of the [Ghidra reader](../images/ghidra-reader.md#get-it) and an
account on the server that may only read. Then run the setup with two more options:

```bash
python3.12 mcp-servers/setup.py --projects ~/code \
  --ghidra --ghidra-image registry.internal/security-platform/spt-ghidra-reader:latest
```

The first time, it asks for the server, the account and the password, which is
not shown while you type. It signs in to check them, and keeps the login in
Docker's own storage and not in your home folder. [Who can still read
it](ghidra-server.md#where-the-login-is-kept) is in the server guide.

If you have a folder with `server.json` and `password` from an older version,
give it once: `--ghidra FOLDER`. The setup takes the login over and offers to
delete the readable password. To change the password later, run
`python3.12 mcp-servers/ghidra_login.py`. It also starts
the server again, if that uses the stored login already.

Later setups keep the server. `--no-ghidra` takes it away, and clients that have its
entry are told so. Give the name of the server and not `localhost`, because that
means the container itself.

`spt-ghidra` takes up to 7 GB of memory, 3 GB of it for Java.
[Give it more](#give-a-server-more-memory-or-cores) for large programs.

- **Each client has its own programs**, up to four from one repository, and
  sees and closes only those. The agents of one session share them. A
  client that does not repeat the `Mcp-Session-Id` header that it gets
  shares its programs with all other clients that do not.
- **Calls run one after the other**, and clients take turns. A call that
  waits longer than 45 seconds gets `BUSY`. If an agent stops a call that
  waits, it is dropped. One that already runs goes on.
- **`STILL_WORKING`** comes after 100 seconds, with what the call does now. The
  work goes on, for hours if needed. The agent makes the same call again and
  gets the result. If nobody asks for it for 10 minutes and another call
  waits, the server ends it and starts Ghidra again.
- **Ghidra has six programs open at a time.** The one that nobody used for
  the longest time makes room and comes back when it is needed. Two
  programs with the same file name, such as two versions, also take turns.
  An agent that asks for the next page after such a change gets
  `CURSOR_STALE` and asks the question again. While two agents work in
  turns on two repositories, or on two programs with one file name, this
  can happen at every page. Let one finish first, or ask narrower
  questions.
- **`STARTING`** means that Ghidra is not ready yet. Try again after some
  seconds.
- **`UNKNOWN_PROGRAM`** comes after a restart of the container. The agent
  then opens the program again.
- **`REVISION_MISMATCH`** or **`PATH_NOT_FOUND`** means that somebody saved a newer revision, or
  moved or deleted the program. The agent closes it and opens what `browse`
  shows. An answer about its other programs can say `newer_revision`, with
  the name of the one that was left out.

If the server cannot sign in, every call gets the reason, such as
`LOGIN_REFUSED`, and `docker compose logs ghidra` has it too. The
[server guide](ghidra-server.md#interpret-failures-and-coverage) says what
to do. The server tries again by itself, after a refused login only every 5
minutes so that the account is not locked. To give it a new
password, run `python3.12 mcp-servers/ghidra_login.py`.

## Give a server more memory or cores

Run the setup again with one of these. The value is kept for later setups.

| Option | Default | Raise it when |
|---|---|---|
| `--source-memory-mb` | 8192 | `trace_source` answers `TRACE_LIMIT` or often `TRACE_STOPPED`, or says that a project waits for room in memory. It keeps up to one hundredth of this in C code |
| `--search-memory-mb` | 3072 | `spt-search` ends while it indexes a very large export |
| `--ghidra-heap-mb` | 3072 | `spt-ghidra` runs out of memory with large programs. This is Java's part, at most 32768. The container gets 4096 more |

`spt-ghidra` uses half of the machine's cores. `--ghidra-cores` takes a number,
`half` or `all`. Several cores help with searches of a whole program for its
decompiled code or numbers, not with opening a program: Ghidra does that with one.

An export that failed three times is not tried again by itself, also with more
memory. Send its folder to `/v1/import`, as in
[the paths for a dashboard](program-search.md#use-it-from-a-dashboard).

## What agents see

In `spt-source`:

- `list_repositories` gives each repository with its branch and commit, and
  names the folders that it cannot search, with the reason.
- `search_source` finds text in one repository, also in a branch or commit that is
  not checked out. It prints `path:line:text`, and at the end how many lines match.
  For files that the agent has in front of it, `rg` is as good. It reads the files as they are at that moment, with your edits. The [rules for agents](source-agent.md#give-the-agent-these-rules)
  explain the options.
- `trace_source` answers which code changes a C field, under which conditions,
  and which calls lead there. It needs no build. The first question about a
  large project takes several calls, because the server reads the project then.
  The [tracing guide](source-trace.md) explains the answers.
- `source_history` answers [which commit changed a line](source-history.md), what
  was there before, and which tags have the change.
- `list_changes` says what a branch or your uncommitted work changed: the files, and in
  C and C++ each function, type and macro, with the functions that call it.

A site or a script can [ask the same without MCP](source-agent.md#ask-from-a-program).

The three tools of `spt-search` have [their own guide](program-search.md). Every
server also has `server_status`, which says [what it does now](server-status.md).

### Search a branch or your edits

An agent needs no instruction for this. Each tool reads the files as they are now, on the branch that is checked out, with your
uncommitted edits. For anything else, `search_source`, `trace_source`, `source_history`, `list_changes` and `search` take `commit`:

| `commit` | What is read |
|---|---|
| Left out | The files as they are now: edits, new files and deleted ones, but not what `.gitignore` names |
| `HEAD` | The last commit of the branch that is checked out, without edits |
| `feature/x` | That branch. If it is checked out, also in a `git worktree` in the projects folder, with the edits there. If the checkout has no such branch, the one of a remote, and then a tag |
| `origin/x` | The branch as the last `git fetch` got it |
| `1a2b3c4` | That commit |

Every answer has the full ID of the commit that it read, and the name of the branch or the number of uncommitted
files. The next page of a source tool stays on the same commit, also if somebody edits a file meanwhile. `search` then asks to begin again.

For uncommitted work, the server makes a commit of its own from the files at one moment. It puts it into its own
folder and changes nothing in your checkout. If the edits cannot be read, such as while a build changes files all the time, the
answer is about the last commit, says so, and has the gap `EDITS_NOT_READ`.
Files over 32 MiB, and those after the first 20,000 files or 128 MiB, are left out, and the gap `FILES_LEFT_OUT` names them.
So are edits of a file that Git changes with a filter, such as `git-lfs` or `git-crypt`.
A new file that may hold a password or a key is left out too, with the gap `SECRETS_LEFT_OUT`.
So is an edit that you told Git to overlook, with `git update-index --skip-worktree` or `--assume-unchanged`, because that is how many people keep their
own password out of Git. The answer then has the file as it was committed, and names it if it is still there.
Edits inside a submodule are not read.
The look for edits may take 8 seconds. On a network drive it needs about as long as `git status` there, and twice that if there are edits. If that takes longer than 8 seconds, answers are about the last commit and have `EDITS_NOT_READ`.
Several checkouts of one project, such as one for each branch, are searched together. Text that is the same in the same place is one hit of `search`, and its `also_in` names the other checkouts.

A trace reads the whole project again after an edit of a C file. That takes minutes for a very large one. Until then the answer is
from the last version that was read, and the gap `EDITS_NOT_READ` names the files that changed since. Give `path` to read only one directory.

Several agents can search at once. Two source searches, one trace and four
program searches run together, and the others wait their turn. A call that waits
longer than 30 seconds gets `SEARCH_BUSY`,
and the agent can send it again.

A question that hangs, such as on a drive that does not answer, ends alone. The others go on:

| Error | What happened | What the agent hears |
|---|---|---|
| `QUESTION_GIVEN_UP` | The question did not end: after 45 seconds in `spt-search`, after a minute in `spt-source` | Not to send it again as it is, and to tell whoever gave it the task. While it hangs, the same question is refused at once |
| `STILL_WORKING` | It is over that time but still works | To send the same call again in a minute |
| `SERVER_RESTARTING` | More than four searches hang, or more than two in `spt-source` or one trace there. So the server ends and Docker starts it again | That its question was not the reason, and to send it again in a minute |

For ten minutes after such a restart, every answer of `spt-search` has `server_restarted` with the time and the reason, so that an agent which leads others
hears of it too. The questions that hung are refused for as long.

When a server goes away in the middle of a call, that call fails. The next ones
work as soon as the server is back, in the same session. Until then each call says
that the server is not there.

### Put the search index on a network drive

The folder for the index can be on a network drive such as NFS, for example because the exports are large. Four things differ there:

- **Only one machine may use it.** SQLite needs memory that all its processes share. The server writes into `in-use.json` every
  10 seconds. A server on another machine sees that, answers `INDEX_IN_USE` and takes over when the first one stops.
- **After a crash or a power cut** of the same machine, the server starts within a minute. It then reads the whole index once to see whether it is damaged, and answers
  have the gap `INDEX_BEING_CHECKED` until that ends.
- **It is slower.** Every part of the index that a question needs comes over the network. With millions of records, one word that hundreds of thousands of
  them have, such as `string`, can end with `SEARCH_TIMEOUT`. Add a second word, or name the field `name`.
- **If the drive itself does not answer**, the server cannot note there which calls hung. After the restart, answers then do not name them, and the same
  question is not refused.

The setup tries with a small file whether the drive has what SQLite needs, and says so if not.

If the index is damaged, on any drive, the server puts it aside as `damaged-index.sqlite`, or as `damaged-again-index.sqlite` if there is one already, and makes a new one from the exports, repositories
and documents. Programs whose export is gone are then missing. Delete the old files when you do not need them.

## Look after it

`python3.12 mcp-servers/status.py` shows all servers: whether they are well, what
each one does now and what failed last. [What the servers are doing](server-status.md)
explains it, with the log and the address for scripts and sites.

Run these in the settings folder: `cd ~/.config/spt-mcp`.

| To | Run |
|---|---|
| See whether Docker keeps them running | `docker compose ps` |
| Read the log of a server, one line for each call | `docker compose logs source`, `search` or `ghidra` |
| Stop the servers until you start them again | `docker compose stop` |
| Start them again | `docker compose up -d` |
| Remove the containers | `docker compose down` |

A server that you stop or remove yourself does not come back after a reboot.
`docker compose up -d` brings it back.

To use a new image, or to change a folder, the image or a port,
run `setup.py` again with that option. It keeps the folders, the ports, the Ghidra
Server, the token and images of your own from the last setup. SPT's own images it takes
as they are now under the tag `latest`. `--new-token` replaces
the token, for example after it was shared by mistake.

## If something is wrong

| You see | Do this |
|---|---|
| A client has no SPT servers, or only `spt_connection_problem` | Run `python3.12 mcp-servers/status.py`. It names each client that is not connected, why, and the command that repairs it. [The menu](menu.md#repair-spt) repairs it with one key. |
| The setup says that your servers run from another folder | An earlier setup ran with another `HOME`. The new one uses that folder and its token, and lets `~/.config/spt-mcp` lead there. Keep the folder. |
| `401` in a program of your own | It sends no token or an old one. The right one is in `headers.json` of the settings folder. |
| A repository is missing | Ask the agent for `list_repositories` and read `skipped`. A checkout counts if it lies in the projects folder or up to three folders deeper, such as `PROJECT/BRANCH/CHECKOUT`. |
| A linked worktree is skipped | Its main checkout must be in the projects folder too. A projects folder under `/tmp`, `/opt` or `/var`, or on Windows, cannot serve linked worktrees. |
| A Ghidra program is missing | Ask the agent for `collection_status`. It names exports that are unfinished, unreadable or failed. |
| The server does not come back after a reboot | The folders for projects, exports and documents must be there when Docker starts. A network drive that is mounted later is not. Run `docker compose up -d`. |
| New exports are not found after a reboot, and all servers are well | A drive that is mounted on the exports folder itself came after Docker, so `spt-search` still sees the empty folder. Run `docker compose restart search`, or let `spt` do it. |
| `permission denied` on a host with SELinux enforcing | Docker needs a label on the folders for projects, exports and documents, and on `~/.config/spt-mcp/index`. See the [container access guide](linux-container-access.md). |

## Who can reach it

Each server listens on `127.0.0.1` only, so other machines cannot connect.
Other users of the same machine can reach the address but not use it without
the token. The token gives access to all servers in this setup. Treat it as a
password, and give each person their own setup. A program that runs as you can
read the token, because what your clients start does too.

The setup makes the token file private. If you run it again and the file was
opened to other users in the meantime, it closes the file and tells you. It
leaves a file of another user, a link, a Windows drive that ignores permissions
and Docker with `userns-remap` as they are. To replace the token, run the setup
with `--new-token`.
[Clients on Windows](#clients-on-windows) then need the new one too.

The second person on one machine gets other ports from the setup, because the servers of the first one have the usual ones.

## Not checked yet

- Docker restarts were checked, and a reboot of a Windows PC with Docker inside
  WSL and a WSL window open. Not checked: a reboot of a Linux machine, Docker
  Desktop, rootless Docker and SELinux enforcing.
- The steps for clients on Windows, and the setting that keeps WSL running, were
  written from the documentation and not run on Windows.
- An entry that starts `connect.py` through `wsl.exe` from Windows. The steps for Windows
  still give the client a copy of the token.
- Codex 0.180 and Claude Code 2.1.358 were checked on Linux. Older versions
  were not.
