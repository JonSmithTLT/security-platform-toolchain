# Use SPT from its menu

**Bottom line:** type `spt` in a terminal, in any folder. It shows what you can do here, checks whether SPT
works, and repairs it with one key. It works out folders, ports, tokens and names itself.

## Open it

```bash
spt
```

```text
  SPT   ~/code/weather   ✓ the servers and their clients work

  weather
  › 1 Build it and run its tests                  2 programs made, 14 tests passed
    2 Find bugs by fuzzing it
    3 Look for secrets and vulnerabilities
    4 Look inside a program with Ghidra
    5 Runs so far                                 3, with their results
    6 Another project

  SPT itself
    7 What else SPT can do                        a guide for each job
    8 Is everything OK?                           checks, and repairs what is not
    9 Connect your Ghidra Server                  for agents, or change its login
    a Replace Ghidra                              with your own zip, or back
    b Let agents start jobs                       without asking you each time
    c Add a job, or set up again                  7 of 7 jobs are here
```

Press the key in front of a line, or use the arrow keys and Enter. `q` or Escape goes back. The menu shows only the
jobs whose images are here.

`spt init` puts the command into `~/.local/bin`, and asks before it adds that folder to your `PATH`. Open a new
terminal after that. If another program there is called `spt`, the setup leaves it alone. Then start
`scripts/spt` in the folder of SPT, which is the same.

## Without a terminal

A script, a pipe or an agent never gets the menu. There, `spt` without anything after it says which jobs are ready on this
machine, the line that starts each, how to get the others, and which server for agents does not work. `spt --json` says the
same as [an answer for a program](answers.md), and `spt --help` lists all commands.

## Do a job

Start `spt` in the folder of your project, or choose `Choose a project`. A folder that you choose there counts as a
project, also if nothing in it says how to build it. A web project has the lines `Build and test the web app` and `See it live while you work on it`. If it is a part of a repository,
start `spt` in that part.

1. Choose a job. Its page shows each choice with the value that it has now. Enter starts it, and the key of a line changes that one.
   When it asks for a value, Enter alone takes the usual one again.
   For Ghidra you first choose a program: SPT lists those that your builds made, and says which are exported.
2. The job runs as `spt run` does, and the menu shows that line. Ctrl+C stops the job and not the menu.
3. After it, the menu offers what fits: run the crashes again after a fix, write a ticket for a bug, go on fuzzing, do it again with one change, or see what was
   different from the run before.

`Runs so far` has the same for each earlier run. [Runs, and how an agent starts them](runs.md).

## Repair SPT

Choose `Is everything OK?`. It looks at Docker, your folder for results, the images, the
servers for agents, the Ghidra Server, and Claude Code and Codex. It asks each server a real question, through the
entry of each client. A line with `✗` has its repair as the first key:

| What is wrong | What the repair does |
|---|---|
| A server is stopped, hangs or is older than its image | Starts the servers again with your settings |
| A server does not accept the token | Gives the servers and the clients one token |
| Another program has the port | Gives the server a free port. The other program goes on |
| Another setup of yours has the ports | Uses that one, or stops it. You choose |
| Claude Code or Codex has an old entry, a wrong one or none | Writes the entries `spt-source`, `spt-search` and `spt-ghidra` again. All others stay |
| The login of the Ghidra Server is gone or refused | Asks for the username and the password, and tries them. If no login is left, it also asks for the server |
| The Ghidra in the image does not fit the version of the server | Opens `Replace Ghidra`. If you find out while you give the login, Enter keeps the login and opens it |
| SPT's folder, or one that the servers read, is not there, such as a network drive after a restart | Nothing, and it makes no empty folder. Connect the drive and look again: then a key starts the servers |
| `spt-search` sees an empty exports folder although yours has files, such as when its drive came after the server started | Restarts the servers |
| A network drive hangs, because its file server does not answer | Nothing. It names the folder after 5 seconds. No program on this machine can read it until the file server answers |
| Docker does not run, or your user may not use it | Nothing. It shows the line that you or your administrator can run |

After a repair SPT looks again. If it is no better, or if you press Ctrl+C, it puts back what was
there before and says so, also when you close the terminal. After a power cut, or if something killed it,
the next start of `spt` does that. A new Ghidra login that worked stays. Programs that you did not start with SPT are never stopped.

- **Show how it is connected** lists each server, its port and what it reads, and the file where each client has its entry.
- **Write a report** makes one text file for the person who helps you. What looks like a token or a password is taken out. It has names of
  your folders and programs, so read it before you send it.

## Replace Ghidra

Choose `Replace Ghidra`. It lists the Ghidra packages in this folder, in your home folder and in `Downloads`. After you
chose one, it builds an image with it, tries that, and asks whether SPT shall use it from now on. The
same screen then has a key to go back to the Ghidra before. [What works with which version](ghidra-replace.md#what-stays-the-same).

## Limits

- Fuzzing a network protocol does not start from the menu. `What else SPT can do` has its guide.
- In a small window, or in a terminal that cannot move its cursor, you type the key and press Enter.
- It repairs only the setup of the user who starts it.
