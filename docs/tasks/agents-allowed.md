# Let an agent start jobs without a question

**Bottom line:** `spt allow-agents` lets Claude Code and Codex start `spt run` without asking you each time, and nothing else.
It shows what it writes into their settings and asks first. `spt allow-agents --off` takes it back.

You need SPT [set up](menu.md), and Claude Code or Codex on the same machine.

## Allow it

In a terminal:

```bash
spt allow-agents
```

It asks which folder has the projects that agents may work on, shows each line with its file, and writes them only after your `y`.
The setup offers the same at its end, and [the menu](menu.md) has the line `Let agents start jobs`.

| Client | File | What is added |
|---|---|---|
| Claude Code | `settings.json` in `~/.claude` | `Bash(spt run *)` in `permissions.allow`, and `spt run *` in `sandbox.excludedCommands`, because Docker does not work in its sandbox |
| Codex | `rules/spt.rules` in `~/.codex` | A rule that allows `spt run`, and the two places where SPT's own `spt` is |

Start a new session of the agent after that, and tell it what to build, scan, fuzz or export. It needs no `docker` line.

## What SPT looks at

Once this is allowed, the client asks nobody. So `spt run` itself refuses what an agent should not start:

| What an agent starts | What SPT does |
|---|---|
| A project | It has to be below your folder. Links are followed first. SPT's own folders, its pack and your settings are never a project |
| A program to export, or a folder with inputs | It has to be in the project |
| A command of its own, for [once](runs.md#run-your-own-command) or to build the project | It runs only in the container, without a network and without added rights |
| The project's own image | It counts only if you said yes to exactly this one: when you make it with `spt project-image`, or when you start a job with it in a terminal |
| The live page of a web app with an API | It reaches the addresses that [you said yes to](frontend-develop.md#with-your-own-api) for this project, and no new one. That list is `live-apis.json` in `~/.config/spt`, and counts also while this is off |
| A run of another project | It is not shown, done again or ended |
| A variable such as `DOCKER_HOST` | It does not count. SPT uses the Docker that you used when you allowed this |
| A question of SPT | It is never asked in an agent's terminal. The answer has the line that you can type |

An agent is every caller that is not a person in a terminal. So the same holds for your own scripts and timed jobs as long as
this is allowed.

**What a job leaves behind:** code of a project runs in the container and can write into the project. What starts programs on
your machine, such as `.git`, `.claude`, `.codex`, `.vscode` or `.envrc`, is only to read there. If a job makes a new one, SPT moves it to
`set-aside` in the folder of the run and says so with the gap `SET_ASIDE`. A Git folder that starts nothing stays.

**The live page** of a web app can change only `node_modules`. A tool that writes other files into the project while it shows the page
needs you to start it.

Everything else of SPT still asks: an upgrade, a new image, and `spt allow-agents` itself.

## See what is allowed

```bash
spt allow-agents --json
```

`data.clients` has the clients that have the line now, and `data.images` the images of projects that you approved.

## Take it back

```bash
spt allow-agents --off
```

If nobody changed the settings since, they are to the letter what they were. Otherwise only the lines above go. They go too if you
had written them yourself before: without this permission nothing would look at what an agent starts.

## When it goes wrong

| You see | Why | Do |
|---|---|---|
| `is not in ..., the folder whose projects agents may use` | The project is somewhere else | Start the job yourself, or run `spt allow-agents` again with a folder that has both |
| `Nobody has approved the image of this project for agents yet` | The image is new, or was made again outside of SPT | Start `spt run build` in a terminal once, and answer the question |
| The agent still asks | Its session is older, or it typed something around the command, such as a variable before it | Start a new session. What it wants around the command goes behind `spt run`, in quotes: `spt run 'set -o pipefail; CI=1 npm test 2>&1 \| tail'`. Without its first part, a failed test would end with 0 |
| `This ran in the sandbox of Claude Code or Codex` | `spt run` leaves the sandbox only if the agent types it alone. A pipe, `<<`, `&&`, `cd`, `timeout` or `2>&1` around it can keep it in, and so does a script that calls it | The message has the folder and the line to type there. The project and the script are right as they are |
| `is not in the form that SPT knows, so it stays as it is` | The settings of Claude Code have a form that SPT does not change | Add the two lines by hand, as the message says |

## Limits

- It holds for `spt run` only. What else your agent may do is up to its own settings.
- If SPT's own folder is in the folder of your projects, an agent that you start in SPT's folder or above it can change SPT, and
  with it this guard. The question says so.
- An agent can read what its client lets it read. SPT keeps jobs from writing outside, and from copying or mounting what is outside.
- Who can set the `PATH` of your agent's commands can put another program in the place of `spt`. Claude Code asks you before a command
  that sets it, and Codex runs one in its sandbox.
- A hard link is the file itself, so a job can read and change a file that has a second name in the project. The sandboxes of
  Claude Code and Codex don't let an agent make one to a file outside. Without a sandbox, they ask before `ln`.
- Tried with Claude Code 2.1.358, with and without its sandbox, and Codex 0.180.0 on Linux. Not tried with Podman, or where Docker labels its containers for SELinux.
