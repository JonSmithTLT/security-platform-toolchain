"""The jobs that SPT starts for a person, an agent and the menu: build, scan, export, fuzz and replay, each with its record.

A job works out its user, mounts, network, image and folder, and never asks for them. Nothing of the project or of the
caller is started on this machine, only in a container: a command of the project is one argument for the shell in there.
scripts/run.py is the command, and run_record.py has the record. docs/tasks/runs.md explains both to those who use them.
"""

import contextlib
import http.client
import itertools
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts"), str(ROOT / "mcp-servers")]
import browser_tests  # noqa: E402
import live_api  # noqa: E402
import project_image  # noqa: E402
import run_compiler  # noqa: E402
import run_guard  # noqa: E402
import run_record as records  # noqa: E402
import run_repairs as repairs  # noqa: E402
import spt_folder  # noqa: E402
import spt_version  # noqa: E402
import testing_pack  # noqa: E402
from run_record import Problem  # noqa: E402
from run_repairs import bind, enforcing  # noqa: E402

from commands import answer, fuzz_package, spt_settings  # noqa: E402

TOOLSET = "/opt/rh/gcc-toolset-16/root/usr/bin"
# Name: (C, C++, the folder of AFL++'s form of it, which SPT has only for GCC). GCC 8.5 is the image's own, so a build with it needs no word about it.
COMPILERS = {"gcc": ("/usr/bin/gcc", "/usr/bin/g++", "gcc8"), "gcc16": (f"{TOOLSET}/gcc", f"{TOOLSET}/g++", "gcc16"), "clang": ("/usr/bin/clang", "/usr/bin/clang++", None)}
CHECKS = ("address", "none")
TREE = "build-spt"     # SPT's own build folder in a CMake project, so that it never touches yours
READ_ONLY = (".git", ".claude", ".codex", ".mcp.json", project_image.FILE)   # A build must not change what starts programs on this machine.
SEEDS = ("seeds", "corpus", "fuzz/seeds", "fuzz/corpus", "tests/seeds", "tests/corpus")
SCANS = {"secrets": "run-secrets", "libraries": "run-osv-scanner", "packages": "run-image-scanner", "package-list": "run-sbom"}
STOP_SECONDS = 120     # A campaign saves its inputs first.
UNATTENDED = "10m"     # How long a campaign lasts when nobody is there to end it.


class Stopped(Exception):
    """The person or a program ended the run."""


def no_docker(error):
    """Why Docker does not answer. An agent in a sandbox gets the line that it typed, to type it again."""
    line = records.without_secrets(shlex.join(["spt", "run", *sys.argv[1:]]))[0] if Path(sys.argv[0]).name == "run.py" else None
    if line and sys.argv[1] not in (*records.KINDS, "again") and fed():   # Typed alone, the command would read nothing and end well.
        line = "spt run 'THE WHOLE LINE, ALSO WHAT COMES BY <<, < OR |'"
    return Problem("NO_DOCKER", repairs.first_run.docker_problem(line) or f"Docker does not answer: {error.strip()[-300:] or 'no reason given'}")


def image(purpose, name):
    """An image by its exact ID, so that a later one with the same name changes nothing in this run."""
    done = subprocess.run(["docker", "image", "inspect", "--format", "{{json .}}", name], capture_output=True, text=True)
    if done.returncode:
        if "No such image" not in done.stderr:
            raise no_docker(done.stderr)
        raise Problem("NO_IMAGE", f"The image {name} is not here. In the folder of your SPT pack, this loads it: bash spt-pack.sh load {name.rpartition('/spt-')[2].partition(':')[0]}", image=name)
    about = json.loads(done.stdout)
    labels = about["Config"].get("Labels") or {}
    return {"for": purpose, "name": name, "id": about["Id"], "version": labels.get("org.opencontainers.image.version"), "commit": labels.get("org.opencontainers.image.revision")}


def own(name):
    return testing_pack.tag(name, "latest")


def build_image(project):
    """The image that builds the project: its own one, if it has such a file, or SPT's."""
    try:
        choices = project_image.load(project / project_image.FILE)
    except spt_version.Problem as problem:
        raise Problem("BAD_PROJECT_IMAGE", str(problem)) from None
    if choices is None:
        return image("build", own("native-rocky8"))
    name = choices.get("tag") or project_image.default_tag(project)
    try:
        found = image("build", name)
    except Problem as problem:
        if problem.code != "NO_IMAGE":
            raise
        raise Problem("NO_PROJECT_IMAGE", f"The project has an image of its own, {name}, and it is not here. `spt project-image` in {project} makes it.", image=name) from None
    if "native_ci.py" not in str(project_image.inspect(found["id"], "Entrypoint")):
        return image("build", own("native-rocky8"))   # It is for another job, such as fuzzing a network program.
    if not project_image.made_here(name):
        raise Problem("OTHER_PROJECT_IMAGE", f"{name} was not made by `spt project-image`, so SPT does not take it for a build.")
    return found


def copied(source, target, within):
    """Copy a file that a container wrote. It can have put a link there, which would lead out of its folder."""
    with run_guard.held(source, within) as handle, open(handle, "rb", closefd=False) as stream:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise OSError(f"{source} is no file")
        with open(target, "xb") as new:
            shutil.copyfileobj(stream, new)


def text_of(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        return stream.read(records.MAX_RECORD)


def loaded(path):
    """What a file of a container says, or {}."""
    try:
        found = json.loads(text_of(path))
    except (OSError, ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


class Job:
    """One run while it works. `options` has every choice, also the ones nobody made. `again` is the run that this one does again."""

    def __init__(self, kind, project, options, *, say, pick=lambda question, choices: None, quiet=False, again=None, same_images=True, meant=None):
        self.pick, self.meant = pick, meant   # What to say about a command that is no program, and reads like the name of a job.
        self.kind, self.project, self.options, self.say, self.quiet = kind, Path(project), dict(options), say, quiet
        self.again, self.same_images = again, same_images
        self.run, self.secrets, self.gaps, self.count, self.locks = None, [], [], 0, []
        self.looked, self.reached = {}, False   # What other images have, and whether Docker can open the folders.
        self.of, self.log, self.tried = None, None, {}   # The image that was looked up last, what the last step printed, and what was missing and was looked for.

    def lacks(self, code, message, **more):
        """Say what the result lacks, and keep that with the run: who looks at it tomorrow needs it too."""
        self.gaps.append(answer.gap(code, records.scrubbed(message, self.secrets), **more))
        if self.run and self.run.data.get("gaps") is self.gaps:   # Else it is an earlier run, which did the job already.
            with contextlib.suppress(OSError):   # A full disk is often what there is to say. The end of the run asks the disk again.
                self.run.save()
        self.say(message)

    def image(self, purpose, find, bring=True):
        """The image for a purpose. To do a run again is to take the same one."""
        self.of = self.earlier(purpose) or self.found(find, again=bring)
        if run_guard.guard and purpose == "build":
            run_guard.image(self, self.of, self.of["name"] == own("native-rocky8") and project_image.LABEL not in (project_image.inspect(self.of["id"], "Labels") or {}))
        repairs.reach(self, self.of)
        return self.of

    def earlier(self, purpose):
        for row in self.again.data["images"] if self.again and self.same_images else []:
            if row["for"] == purpose:
                try:
                    return {**image(purpose, row["id"]), "name": row["name"]}
                except Problem as problem:
                    if problem.code != "NO_IMAGE":
                        raise
                    raise Problem("IMAGE_GONE", f"The image of {self.again.name} is not here any more: {row['name']} {row['id'][7:19]}. With --new-image it takes the one of today.") from None
        return None

    def found(self, find, again=True):
        """An image, which SPT brings if it is not here and a person agrees."""
        try:
            return find()
        except Problem as problem:
            name = problem.details.pop("image", None)   # Only for this.
            brings = {"NO_IMAGE": repairs.image, "NO_PROJECT_IMAGE": repairs.project_image_of}.get(problem.code)
            if not (again and brings and brings(self, name)):
                raise
        return self.found(find, again=False)

    def only(self, what, others, text):
        """Wait for nobody: say so if another run works on the same thing. `others` are the runs that could."""
        repairs.results(self, self.of)   # The lock is there.
        lock = records.alone(what)
        self.locks.append(lock)
        if not lock.__enter__():
            raise Problem("BUSY", f"{text} now. Wait for its end, or stop it first.", retry=answer.SAME)
        # A container can go on after its command was killed, and then nobody has the lock.
        if other := next((run for run in others if not run.problem and not run.data["ended"] and records.state(run) == "running"), None):
            raise Problem("BUSY", f"{text} now, as {other.name}. Wait for its end, or end it: spt run stop {other.name}", retry=answer.SAME)

    def begin(self, images, on=None, **facts):
        shown = dict(self.options)
        if shown.get("command"):
            shown["command"], self.secrets = records.without_secrets(shown["command"])
        repairs.results(self, images[0])
        self.run = records.begin(self.kind, self.project, options=shown, images=images, on=on, same_as=self.again, gaps=self.gaps, **facts)
        self.say(f"{self.run.name.capitalize()} in {self.run.folder}")
        if self.again and "source" not in facts:
            changed = records.changed_since(self.again)
            if changed is None:
                self.lacks("SOURCE_UNKNOWN", f"Nobody can say whether the files are those of {self.again.name}: {self.again.data['source']['unknown'] or self.run.data['source']['unknown']}.")
            elif changed:
                self.lacks("SOURCE_CHANGED", f"The files are not those of {self.again.name}: {', '.join(changed[:5])}{f' and {len(changed) - 5} more' if len(changed) > 5 else ''}.", count=len(changed), at=changed)
        return self.run

    def used(self, path, name=None):
        """Write down an input, and say so if it is not the one of the run that is done again. `name` is where it comes from, if this is a copy."""
        row = {**records.contents(path), "path": str(name or path)}
        self.run.data["inputs"].append(row)
        self.run.save()
        for was in self.again.data["inputs"] if self.again else []:
            if was["path"] == row["path"] and was["sha256"] != row["sha256"]:
                self.lacks("INPUT_CHANGED", f"{row['path']} is not what it was for {self.again.name}.")
        return row

    def step(self, name, of, command, *, mounts=(), env=(), more=(), entrypoint=None, workdir=None, screen=False, init=True, detached=False, apart=False, given=False):
        """Run one container and give back its exit code. What it prints goes to the person and into logs/. With `screen`
        the program in it gets the terminal, if there is one, because it has a dashboard or a summary of its own. `more` has options for Docker. A `detached` one goes on after this, and its name is in self.box.
        With `apart` its standard output goes to ours as it is, and not to standard error. With `given` it reads our standard input."""
        self.count += 1
        label = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        box = self.box = f"spt-{self.run.id[:8]}-{self.count}"
        tty = screen and not self.quiet and sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()
        line = ["docker", "run", *(["-d"] if detached else []), "--rm", *(["--init"] if init else []), "--pull=never", "--name", box, "--label", f"{records.LABEL}={self.run.id}", *([] if "--network" in more else ["--network", "none"]),
                "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop=ALL", "--security-opt=no-new-privileges", *(["--security-opt=label=disable"] if enforcing() else []),
                *(["-it"] if tty else ["-i"] if given else []), *(["--entrypoint", entrypoint] if entrypoint else []), *(["-w", str(workdir)] if workdir else []),
                *(part for pair in (*env, *(["SPT_RUN=1"] if screen else [])) for part in ("-e", pair)), *(part for one in mounts for part in one), *more, of["id"], *command]
        row = {"name": name, "command": [records.scrubbed(word, self.secrets) for word in line], "exit_code": None}
        self.run.data["steps"].append(row)
        self.run.save()
        self.say(name)
        line = run_guard.guard.sealed(line, len(line) - len(command) - 1) if run_guard.strict() else line
        if detached:
            # A signal in this moment would end only Docker's command, and the container could start after that.
            held = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM, signal.SIGHUP))
            try:
                done = subprocess.run(line, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=STOP_SECONDS)
            except subprocess.TimeoutExpired:
                raise Problem("DOCKER_FAILED", f"Docker did not start the container within {STOP_SECONDS} seconds.") from None
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, held)
            if done.returncode:
                row["exit_code"] = done.returncode
                self.run.save()
                raise not_started(line, done.stderr)
            return 0
        logs = self.run.folder / "logs"
        logs.mkdir(exist_ok=True)
        self.log = logs / f"{self.count}-{label}.log"
        said, moved = [], []
        writes = run_guard.strict() and any(one == bind(self.project, self.project, write=True) for one in mounts)
        try:
            with caught(), run_guard.watched(self.project, self.run.folder, box, moved) if writes else contextlib.nullcontext():
                # A dashboard needs the terminal. Everything else gets a group of its own, so that Ctrl+C reaches only this program, which then ends the container.
                # With a terminal, all that a container prints is standard output, so the other has only what Docker itself says.
                work = subprocess.Popen(line, stderr=subprocess.PIPE) if tty else subprocess.Popen(
                    line, stdin=None if given else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE if apart else subprocess.STDOUT, start_new_session=True)
                readers = [threading.Thread(target=self.follow, args=(stream, None if tty else self.log, said, raw), daemon=True) for stream, raw in ((work.stdout, apart), (work.stderr, False)) if stream]
                try:
                    for reader in readers:
                        reader.start()
                    code = work.wait()
                except (KeyboardInterrupt, Stopped):
                    self.say("Stopping. Ctrl+C once more ends it at once.")
                    end(work, box)
                    row["exit_code"] = work.returncode
                    raise Stopped from None
                finally:
                    for reader in readers:
                        reader.join(timeout=30)
        finally:
            if moved:
                self.lacks("SET_ASIDE", f"The job brought {', '.join(moved[:5])}{f' and {len(moved) - 5} more' if len(moved) > 5 else ''} into the project, which could start programs on this machine. So SPT moved that to {self.run.folder / 'set-aside'}.", at=moved[:50])
        row["exit_code"] = code
        self.run.save()
        # Docker's own errors end with 125, and some with 126 or 127, as a shell in the container does when it can't start a program. Then the words say whose they are.
        words = [text for text in said if text.strip() and not text.startswith("WARNING")]
        if code == 125 and self.kind != "command" or code in (125, 126, 127) and words and words[0].startswith("docker: "):
            raise not_started(line, "".join(words))
        return code

    def follow(self, stream, path, said, raw=False):
        """Pass on what a container prints, line by line, and keep it without the secrets of the command. If it is `raw`, each byte goes to standard output as it came."""
        log = None
        try:
            log = path and open(path, "a", encoding="utf-8")   # noqa: SIM115 - closed below, also if the disk is full
        except OSError as error:
            self.lacks("LOG_CUT", f"{path} can't be written: {error.strerror}.")
        for line in stream:
            text = records.scrubbed(line.decode("utf-8", "replace"), self.secrets)
            try:
                if log:
                    log.write(text)
                    log.flush()
            except OSError as error:
                # Go on reading, or the container waits for ever to print its next line.
                self.lacks("LOG_CUT", f"{path} is not complete: {error.strerror}.")
                with contextlib.suppress(OSError):
                    log.close()
                log = None
            said.append(text)
            del said[:-40]
            with contextlib.suppress(OSError):
                if raw:
                    sys.stdout.buffer.write(line)
                    sys.stdout.buffer.flush()
                else:
                    print(text, end="", file=sys.stderr, flush=True)
        if log:
            log.close()


def not_started(line, said):
    """Why Docker could not start a container, by what it said."""
    folder = repairs.closed(line, said)
    said = re.sub(r"^docker: (?:Error response from daemon: )?|^.*docker run --help.*$", "", said.strip(), flags=re.MULTILINE).strip()
    return Problem("DOCKER_FAILED", repairs.why_closed(folder) if folder else f"Docker could not start the container: {said[-500:] or 'it gave no reason'}")


@contextlib.contextmanager
def caught():
    """A program that ends this one with a signal gets the same as Ctrl+C."""
    def stop(*_):
        raise Stopped
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    # nohup has the one of a closed terminal ignored, so that a run over a weekend goes on.
    old = {number: signal.signal(number, stop) for number in (signal.SIGTERM, signal.SIGHUP) if signal.getsignal(number) != signal.SIG_IGN}
    try:
        yield
    finally:
        for number, handler in old.items():
            signal.signal(number, handler)


def end(work, box):
    """End a container, so that it can save what it has. A second Ctrl+C does not wait for that."""
    try:
        subprocess.run(["docker", "stop", "--time", str(STOP_SECONDS), box], capture_output=True, start_new_session=True)
        work.wait(timeout=30)
    except (KeyboardInterrupt, Stopped, subprocess.TimeoutExpired):
        subprocess.run(["docker", "kill", box], capture_output=True, start_new_session=True)
        with contextlib.suppress(subprocess.TimeoutExpired):
            work.wait(timeout=30)


# Build

def compiler_line(of, path):
    done = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "--entrypoint", path, of["id"], "--version"], capture_output=True, text=True)
    return done.stdout.splitlines()[0].strip() if done.returncode == 0 and done.stdout.strip() else None


def last_command(project, kinds=("build",)):
    """The last command that somebody gave to build the project, and its run. "" gives the one before up, and None says that
    nobody gave one. One that the shell did not find was a slip."""
    had = [run for run in reversed(records.every(project)) if run.kind in kinds and not run.problem and run.data["project"] == str(project)
           and isinstance(run.data["options"].get("command"), str) and (run.data["options"]["command"] or not run.data["options"].get("command_from")) and (run.data["ended"] or {}).get("exit_code") not in (126, 127)]
    # A run that took it from another one says so. It counts only if that one is gone.
    run = next((run for run in had if not run.data["options"].get("command_from")), had[0] if had else None)
    return (run.data["options"]["command"], run) if run else (None, None)


def compiled(path):
    """Whether a compiler or ar made this file."""
    with contextlib.suppress(OSError), os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:   # A pipe never answers.
        made = stream.read(8) if stat.S_ISREG(os.fstat(stream.fileno()).st_mode) else b""
        return made[:4] == b"\x7fELF" or made in (b"!<arch>\n", b"!<thin>\n")
    return False


def aged(folder):
    """Give what a compiler made an old date in a copy of a project, so that make and ninja build it again."""
    for place, names, files in os.walk(folder):
        names[:] = [name for name in names if name not in (".git", "node_modules", TREE)]
        for name in files:
            path = os.path.join(place, name)
            if not os.path.islink(path) and compiled(path):
                with contextlib.suppress(OSError):
                    os.utime(path, (1, 1))


def shared_git(project):
    """The Git folder outside of the project that a worktree or a submodule needs, or None. It has to point back, so that a
    project can't name just any folder."""
    with contextlib.suppress(OSError, UnicodeDecodeError, IndexError):
        link = project / ".git"
        if link.is_file() and not link.is_symlink():
            own = (project / link.read_text(encoding="utf-8").partition("gitdir:")[2].strip()).resolve()
            if (own / "commondir").is_file():
                shared = (own / (own / "commondir").read_text(encoding="utf-8").strip()).resolve()
                back = Path((own / "gitdir").read_text(encoding="utf-8").strip())
                right = own.parent == shared / "worktrees" and (own / back).resolve() == link.resolve()
            else:
                shared = own
                place = re.search(r"^\s*worktree\s*=\s*(.+?)\s*$", (own / "config").read_text(encoding="utf-8"), re.MULTILINE)
                right = bool(place) and (own / place[1].strip('"')).resolve() == project.resolve()
            if right and (shared / "objects").is_dir() and not shared.is_relative_to(project.resolve()):
                return shared
    return None


def detected(project, tree, output):
    """What builds the project, by its files, as (step, line for the shell). The test step is the one that is named so."""
    cores = "$(nproc)"
    if (project / "build.sh").is_file():
        return [("Building", "bash ./build.sh")]
    if (project / "CMakeLists.txt").is_file():
        place = shlex.quote(tree)
        kept = shlex.quote(str(output))
        # CTest's own log has each try of a test that it repeats. The JUnit file has only the last.
        return [("Building", f"mkdir -p {TREE} && echo '*' > {TREE}/.gitignore && cmake -S . -B {place} -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON && cmake --build {place}"),
                ("Testing", f"ctest --test-dir {place} --output-on-failure --output-junit {kept}/tests.xml; code=$?; "
                            f"cp {place}/Testing/Temporary/LastTest.log {kept}/tests.log 2> /dev/null; exit $code")]
    make = next((project / name for name in ("GNUmakefile", "makefile", "Makefile") if (project / name).is_file()), None)
    if make is None and (project / "configure").is_file():
        return [("Building", f"./configure && make -j{cores}"), ("Testing", "if grep -q '^check:' Makefile; then make check; fi")]
    if make is None:
        raise Problem("NO_BUILD_COMMAND", f"{project} has no build.sh, CMakeLists.txt, Makefile or configure, so SPT can't tell how to build it. Give the command once, and the next builds take it too: spt run build -- COMMAND")
    found = re.search(r"^(check|test)\s*:", make.read_text(encoding="utf-8", errors="replace"), re.MULTILINE)
    return [("Building", f"make -j{cores}"), *([("Testing", f"make {found[1]}")] if found else [])]


def project_mounts(project, source=None):
    """The project at its own path, which keeps the paths in debug information right."""
    source = source or project
    shared = shared_git(project)
    if source != project and os.path.exists(project / ".git") and not (source / ".git").exists():
        # A copy has no history of its own, and a build can ask for it. This is where the real one is mounted.
        (source / ".git").mkdir() if (project / ".git").is_dir() else (source / ".git").touch()
    # SPT's own folder can be in the project, and the records of the runs are in it.
    home, real = spt_folder.current().resolve(), project.resolve()
    if shared:
        run_guard.shared(shared)
    closed = dict.fromkeys([*READ_ONLY, *run_guard.protected(project)]) if run_guard.strict() else READ_ONLY
    own = [home.relative_to(real)] if home.is_relative_to(real) and home != real else []
    inside = [name for name in (*closed, *own) if os.path.exists(source / name) and not (run_guard.strict() and (project / name).is_symlink())]
    if source != project and repairs.first_run.on_share(home):
        # Docker mounts these in the copy, and root, which can be nobody on a network drive, has to get through the folders above them. On a disk of this machine
        # a closed project stops no root, but its copy does here. What such a folder kept from others is closed itself then.
        for folder in sorted({source / above for name in inside for above in Path(name).parents}):
            if not (mode := folder.stat().st_mode) & 1:
                for one in folder.iterdir():
                    if not one.is_symlink():
                        one.chmod(one.stat().st_mode & ~0o007)
                folder.chmod(mode | 1)
    return [bind(source, project, write=True), *(bind(project / name, project / name) for name in inside), *([bind(shared, shared)] if shared else [])]


def build(job):
    options, project = job.options, job.project
    of = job.image("build", lambda: build_image(project))
    if options.get("command") is None and not job.again:
        options["command"], before = last_command(project)
        if before:
            options["command_from"] = before.name
            if options["command"]:
                job.say(f"The command of {before.name}: {options['command']}. To give it up: spt run build --")
    if options.get("command") and records.HIDDEN in options["command"]:
        raise Problem("SECRET_NEEDED", f"The command had a password or a token, which SPT does not keep. Give it again: spt run build -- {options['command']}")
    c, cxx, _ = COMPILERS[options["compiler"]]
    tree = f"{TREE}/{options['compiler']}-{of['id'][7:19]}"
    if not options.get("command"):
        detected(project, tree, project)   # Say now if there is nothing to build.
    job.only(f"build-{records.hashlib.sha256(str(project).encode()).hexdigest()[:12]}", builds(project), f"{project} is built")
    repairs.project(job, of)
    compiler = compiler_line(of, c)
    steps = [("Building", options["command"])] if options.get("command") else detected(project, tree, project)
    # make keeps what another compiler made, and only the person knows which of their files can be built anew. So the image's own
    # GCC builds in the project, and every other one in a tree of the run. SPT's own folder for CMake has a part for each.
    options["in_tree"] = options["compiler"] != "gcc" and (bool(options.get("command")) or not any(TREE in line for _, line in steps))
    run = job.begin([of], compiler=compiler)
    source, folders, objects = project, [], []
    if not options.get("command"):
        steps = detected(project, tree, run.output)
    chosen = [] if options["compiler"] == "gcc" else [f"CC={c}", f"CXX={cxx}", f"MAKEFLAGS=CC={c} CXX={cxx}", f"PATH={Path(c).parent}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
    if options["in_tree"]:
        source = run.folder / "tree"
        job.say(f"{options['compiler']} builds in {source}, so that nothing that another compiler made gets into it")
        folders, objects = copy_source(job, source)
    # Before the first step, because the project's own commands can put a link where one of these folders was.
    mounts = [*project_mounts(project, source), bind(mounted(run.output, project, source), run.output, write=True)]
    log = None
    if chosen:
        stand_in, log = run_compiler.stand_in(run.output, c, cxx)
        mounts += stand_in
    before, began = records.files_in(source), time.time_ns()
    try:
        for name, line in steps:
            code = job.step(name, of, ["build", "--", "bash", "-c", line], mounts=mounts, env=chosen, workdir=project)
            if code:
                if objects:
                    without(job, objects)
                if options["in_tree"] and TREE in line and (project / TREE).is_dir():
                    job.lacks("CMAKE_FOLDER", f"{TREE} is not in that tree, because SPT made it for its own builds in the project. To build with {options['compiler']} there, leave the command out: "
                                              f"spt run build --compiler {options['compiler']} --", at=[TREE])
                elif folders and name == "Building":
                    job.lacks("CMAKE_FOLDER", f"{folders[0]} is not in that tree, because CMake made it for one compiler. If the command needs it, give the whole command, such as: "
                                              f"spt run build --compiler {options['compiler']} -- 'cmake -S . -B {folders[0]} && cmake --build {folders[0]}'", at=folders)
                if log and name == "Building" and (taken := run_compiler.compiled_by(log)):
                    job.lacks("COMPILER_TAKEN", f"The project names {' and '.join(name for name, _ in taken)} on its own{place_of(project, run_compiler.BY_PATH)}, and {options['compiler']} took that place. If the code is only for GCC 8, build it without --compiler.")
                run.end("failed", code, "The tests failed" if name == "Testing" else "The build failed")
                return 1
    finally:
        if log:
            run_compiler.told(job, log, options["compiler"])
        # Also of a build that failed or was stopped: what it made is there.
        for number, path in enumerate(records.test_logs(source, began) if options.get("command") else (), 1):
            with contextlib.suppress(OSError):
                copied(path, run.output / f"tests{f'-{number}' if number > 1 else ''}.log", run_guard.place(source))
        run.data["made"] = records.made_since(source, before)
        run.save()
    if options["in_tree"] and not any(compiled(path) and path.lstat().st_mtime != 1 for path in source.rglob("*") if not path.is_symlink()):
        job.lacks("NOTHING_BUILT", f"Nothing was built by {compiler}: the project takes it for up to date. Remove what was built in the project, and build again.")
    elif options["in_tree"]:
        mixed(job, source, compiler)
    version = re.search(r"\d+\.\d+\.\d+", run.data["compiler"] or "")
    other = [row["path"] for row in run.data["made"] if version and row["compilers"] and not any(version[0] in text for text in row["compilers"])]
    if other:
        job.lacks("OTHER_COMPILER", f"{', '.join(other[:5])} {'was' if len(other) == 1 else 'were'} made by another compiler than {run.data['compiler']}: {'; '.join(run.data['made'][[row['path'] for row in run.data['made']].index(other[0])]['compilers'][:3])}. The project names its compiler itself{place_of(project)}.", at=other)
    run.end("finished", 0)
    return 0


def without(job, objects):
    job.lacks("OBJECTS_LEFT_OUT", f"{len(objects)} object {'file' if len(objects) == 1 else 'files'} of an earlier build, such as {objects[0]}, {'is' if len(objects) == 1 else 'are'} not in the copy, because another compiler made {'it' if len(objects) == 1 else 'them'}. "
                                  "If the project takes that for done, remove what was built there, such as with make clean, and try again.", at=objects[:50])


def mixed(job, source, compiler):
    """Say which objects and libraries of an earlier build are in a copy and were not built again. What Git keeps belongs to the project."""
    old = [str(path.relative_to(source)) for path in source.rglob("*") if (path.suffix in (".o", ".lo", ".a") or ".so" in path.name) and not path.is_symlink() and path.lstat().st_mtime == 1 and compiled(path)]
    if old := sorted({*old} - records.in_git(job.project)) if old else []:
        job.lacks("NOT_BUILT_AGAIN", f"{len(old)} {'file was' if len(old) == 1 else 'files were'} not built by {compiler}, such as {old[0]}. A program with {'it' if len(old) == 1 else 'them'} has parts of another compiler. "
                                     "If an earlier build made that, remove what was built in the project, such as with make clean, and build again.", at=old[:50])


def forget_copies(project, run):
    """Remove the copies of the project that are left of runs for the fuzzer, such as of one that was killed."""
    for other in records.every(project):
        left = [other.folder / name for name in ("source", "work") if (other.folder / name).is_dir()]
        if left and not other.problem and other.id != run.id and records.state(other) not in ("running", "unknown"):
            for folder in left:
                removed(folder)


def removed(folder):
    """Remove a copy of a project, also folders in it that nobody may write into. Gives back whether it is gone."""
    def again(work, path, _):
        with contextlib.suppress(OSError):
            os.chmod(os.path.dirname(path), 0o700)
            if not os.path.islink(path):
                os.chmod(path, 0o700)
            shutil.rmtree(path, ignore_errors=True) if os.path.isdir(path) and not os.path.islink(path) else work(path)
    shutil.rmtree(folder, onexc=again)
    return not folder.exists()


def mounted(place, project, source):
    """A folder that a container gets at its own path. If that lies in the project, the copy needs it too, and Docker would make it as root."""
    if source != project and place.is_relative_to(project):
        (source / place.relative_to(project)).mkdir(parents=True, exist_ok=True)
    return place


def builds(project):
    """The runs that write into the folders of the project itself."""
    return [run for run in records.every(project) if run.kind in ("build", "web") and not (run.data or {"options": {}})["options"].get("live") and (run.problem or run.data["project"] == str(project))]


# Scan

def grype_data(folder):
    about = loaded(folder / "grype-db-manifest.json")
    if not about.get("archive_sha256"):
        return None
    return {"for": "packages", "path": str(folder), "version": about.get("built"), "sha256": about["archive_sha256"]}


def osv_data(folder):
    """OSV's data has only the time of its download, so SPT works out the checksum."""
    if not any(folder.rglob("all.zip")):
        return None
    return {"for": "libraries", "path": str(folder), "version": loaded(folder / "metadata.json").get("fetched_at"), "sha256": records.contents(folder)["sha256"]}


def scan(job):
    project = job.project
    of = job.image("scan", lambda: image("scan", own("scanners")))
    home = spt_folder.current()   # After the image: until then, SPT's folder can go to another place.
    repairs.project(job, of, os.R_OK)
    places = {"libraries": (spt_folder.part(home, "vulnerability-data") / "osv", "/osv-db", osv_data), "packages": (spt_folder.part(home, "grype-db"), "/grype-db", grype_data)}
    run = job.begin([of])
    codes, ended = [], {}
    for part, command in SCANS.items():
        mounts = [bind(project, "/workspace")]
        if part in places:
            folder, target, look = places[part]
            row = look(folder) if folder.is_dir() else None
            if row is None and repairs.data(job, part, of):
                folder = {"libraries": spt_folder.part(home, "vulnerability-data") / "osv", "packages": spt_folder.part(home, "grype-db")}[part]
                row = look(folder) if folder.is_dir() else None
            if row is None:
                codes.append(20)
                here = repairs.packed_data()
                job.lacks("NO_DATA", f"Known vulnerabilities of {part} were not looked for: {folder} has no data for that. "
                                     + (f"`spt run scan` in a terminal asks you, and then unpacks it from {here}." if here else "docs/images/scanners.md says how to get it."), at=[part])
                continue
            run.data["data"].append(row)
            mounts.append(bind(folder, target))
        (run.output / part).mkdir()
        ended[part] = job.step(f"Scanning: {part}", of, [command], mounts=[*mounts, bind(run.output / part, "/artifacts", write=True)], env=[f"JOB_ID={run.id}", "HOME=/tmp"], screen=True, init=False)   # This image brings its own init.
        codes.append(ended[part])
        if (loaded(run.output / part / "job-report.json").get("error") or {}).get("code") == "STOPPED":
            raise Stopped   # In a terminal, Ctrl+C reaches the scan and not this program.
    for part in SCANS:
        report = loaded(run.output / part / "job-report.json")
        if report.get("error"):
            job.gaps.append(answer.gap("NOT_SCANNED", f"{part}: {report['error'].get('message')}", at=[part]))
        elif not report and part in ended:
            job.lacks("NOT_SCANNED", f"{part}: the scan ended with {ended[part]} and wrote no report. Maybe the machine had too little memory.", at=[part])
    # Something found says more than a part that was not scanned, and that says more than nothing found.
    code = next((code for code in (10, 20, 30) if code in codes), next((code for code in codes if code), 0))
    done = any(code in (0, 10, 30) for code in codes)
    run.end("finished" if done else "failed", code, None if done else "Nothing was scanned")
    return code


# Settings of the project

def settings(job, name):
    """The settings of the project as they are now, kept in the run so that it can be done again with them."""
    own = job.project / spt_settings.FILE_NAME
    was, within = (job.again.folder / "spt.toml", job.again.folder.resolve()) if job.again else (own, job.project)
    if not was.is_file():
        return None, {}
    if not job.again:
        was, within = own.resolve(), run_guard.place(records.checkout(job.project) or job.project)
        if not was.is_relative_to(within):
            raise Problem("BAD_SETTINGS", f"{own} is a link to {was}, outside of the project. Put the file itself there.")
    try:
        with contextlib.suppress(FileExistsError):
            copied(was, job.run.folder / "spt.toml", within)
        job.used(was, own)
        return job.run.folder / "spt.toml", tomllib.loads((job.run.folder / "spt.toml").read_text(encoding="utf-8")).get(name, {})
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise Problem("BAD_SETTINGS", f"{was}: {error}") from None


# Export

def exports_of(program, digest):
    """Where the exports of exactly this program go, the newest last."""
    place = spt_folder.part(spt_folder.current(), "exports") / (re.sub(r"[^A-Za-z0-9._-]", "-", program.name).lstrip(".-") or "program")
    found = [(int(match[1] or 1), path) for path in (place.iterdir() if place.is_dir() else ()) if (match := re.fullmatch(rf"{digest[:12]}(?:-(\d+))?", path.name))]
    return place, [path for _, path in sorted(found)]


def export(job):
    options = job.options
    program = Path(options["program"])
    if not program.is_file():
        raise Problem("NO_PROGRAM", f"{program} is no file." + (" That run exported it, and it is gone." if job.again else ""))
    if not os.access(program, os.R_OK):
        raise Problem("NO_PROGRAM", f"You may not read {program}.")
    of = job.image("export", lambda: image("export", own("ghidra-reader")))
    digest = records.checksum(program)
    place = exports_of(program, digest)[0]
    job.only(f"export-{digest[:12]}", [run for run in records.every() if run.kind == "export" and (run.data.get("results") or "").startswith(f"{place}/{digest[:12]}")], f"{program} is exported")
    there = exports_of(program, digest)[1]
    newest = there[-1] if there and not options.get("new") and not job.again else None
    # Two projects can have the same program, and so the same export. Each has a run of its own.
    before = next((run for run in reversed(records.every()) if newest and run.kind == "export" and run.data.get("results") == str(newest) and run.data.get("project") == str(job.project)), None)
    complete = bool(newest and loaded(newest / "manifest.json"))
    fill = wanting(of, newest) if complete else None
    if complete and not fill:
        job.say(f"This program is exported already, in {newest}. --new makes another export and keeps this one.")
        if before and (before.data["ended"] or {}).get("how") == "finished":
            job.run = before
        else:   # Another project made it, or that run was ended when all was written.
            job.begin([of], on=before, results=str(newest)).end("finished", 0)
        return 0
    last = re.fullmatch(r"[0-9a-f]{12}(?:-(\d+))?", there[-1].name) if there else None
    target = newest or place / (digest[:12] + (f"-{int(last[1] or 1) + 1}" if last else ""))
    place.mkdir(parents=True, exist_ok=True)
    run = job.begin([of], on=before, results=str(target))
    job.used(program)
    _, chosen = settings(job, "ghidra-export")
    line = ["export-verbose", *(["/sample/" + program.name] if not fill else []), "--output", f"/artifacts/{target.name}", "--settings", "/run-settings.toml" if chosen else "none"]
    line += fill[3:] if fill else ["--resume"] if newest else []
    for name in ("cores", "time"):
        if options.get(name):
            line += ["--cores" if name == "cores" else "--timeout", str(options[name])]
    if newest:
        job.say(f"Going on with {'the gaps of ' if fill else ''}{newest}")
    began = last_written(target / "heartbeat.json")
    mounts = [bind(program, f"/sample/{program.name}"), bind(place, "/artifacts", write=True), *([bind(run.folder / "spt.toml", "/run-settings.toml")] if chosen else [])]
    code = job.step("Exporting", of, line, screen=True, mounts=mounts)
    if code and last_written(target / "heartbeat.json") != began and (heap := repairs.more_memory((loaded(target / "heartbeat.json").get("error") or {}).get("message"), chosen)):
        job.say(f"Ghidra ran out of memory. Once more, with {heap} MiB")
        line = [word for number, word in enumerate(line) if "--heap-mb" not in (word, line[number - 1])]
        code = job.step("Exporting with more memory", of, [*line, *([] if fill or newest else ["--resume"]), "--heap-mb", str(heap)], screen=True, mounts=mounts)
    if code and last_written(target / "heartbeat.json") != began and (loaded(target / "heartbeat.json").get("error") or {}).get("code") == "STOPPED":
        raise Stopped   # In a terminal, Ctrl+C reaches Ghidra and not this program.
    run.end(*(("finished", 0) if code == 0 else ("failed", code, "The export did not end. " + ("Run it again, and it goes on." if (target / "checkpoint.json").is_file() else "The lines above say why."))))
    return 0 if code == 0 else 1


def last_written(path):
    with contextlib.suppress(OSError):
        return path.stat().st_mtime_ns
    return None


# The reader's own rule for what another try can add, asked where the reader and all that it needs is.
ASK = """import json, sys
from pathlib import Path
from commands.ghidra_reader import gaps
folder = Path(sys.argv[1])
print(json.dumps(gaps.arguments(folder, json.loads((folder / "manifest.json").read_bytes()))))"""


def wanting(of, folder):
    """What to give the reader so that it adds what an export lacks, or None if nothing is missing or another try can't help."""
    about = loaded(folder / "manifest.json")
    if not any(about.get(name) for name in ("timeouts", "errors", "decompile_errors", "untrusted_c")):
        return None
    done = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                           *bind(folder, f"/artifacts/{folder.name}"), "--entrypoint", "/opt/reader/bin/python", of["id"], "-c", ASK, f"/artifacts/{folder.name}"], capture_output=True, text=True)
    with contextlib.suppress(ValueError):
        return json.loads(done.stdout)
    return None


# Fuzz

def copy_source(job, target):
    """Copy the project for a build of its own, and give back the folders of CMake and the objects that stay behind. The folders name their
    compiler. Objects stay if their source is beside them: if something takes one for done that is not, the build fails and does not mix
    two compilers. What else a compiler made keeps its place and gets an old date, so that make builds it again."""
    project, home, folders, objects, closed = job.project, spt_folder.current(), [], [], []

    def left(place, names):
        place = Path(place)
        # SPT's own folder can be in the project too, and the copy with it.
        skipped = {name for name in names if name in (".git", "node_modules", TREE) or place / name == home}
        for name in set(names) - skipped:
            # A link is copied as it is. It can lead into a folder that this user may not look into, and then each question about what is there is an error.
            path, link = place / name, (place / name).is_symlink()
            if records.unreadable(path):
                skipped.add(name)
                closed.append(str(path.relative_to(project)))
            elif not link and path.is_dir() and os.path.isfile(path / "CMakeCache.txt") or name in ("CMakeCache.txt", "CMakeFiles"):
                skipped.add(name)
                if not link and path.is_dir() and name != "CMakeFiles":
                    folders.append(str(path.relative_to(project)))
            elif records.stays_behind(name, names):
                skipped.add(name)
                objects.append(str(path.relative_to(project)))
            elif not link and not path.is_dir() and not path.is_file():
                skipped.add(name)   # A socket or a pipe cannot be copied.
        return skipped
    try:
        run_guard.copy_tree(run_guard.place(project), target, run_guard.place(project), left)
        aged(target)
    except BaseException as error:
        removed(target)   # Nothing was built in it, and on a full disk it is what fills it.
        if not isinstance(error, shutil.Error):
            raise
        raise Problem("NOT_COPIED", f"{len(error.args[0])} files of the project can't be copied, such as {error.args[0][0][0]}: {error.args[0][0][2]}") from None
    if closed:
        what = f"{min(closed)} is" if len(closed) == 1 else f"{len(closed):,} files and folders of the project, such as {min(closed)}, are"
        job.lacks("NOT_COPIED", f"{what} not in the copy, because you can't read {'it' if len(closed) == 1 else 'them'}. The build goes on without.", count=len(closed), at=sorted(closed))
    return sorted(folders), sorted(objects)


def fuzz_build(job, of, folder):
    """Build a copy of the project with AFL++'s compiler, and pack the program that is asked for. Gives back the package."""
    options, project = job.options, job.project
    afl = f"/opt/spt/afl/{COMPILERS[options['compiler']][2]}/bin"
    c, cxx = f"{afl}/afl-gcc-fast", f"{afl}/afl-g++-fast"
    source = folder / "source"
    forget_copies(project, job.run)
    repairs.project(job, of, os.R_OK)
    job.say("Copying the project, so that its own files stay as they are")
    beside = records.beside_git(project) if not job.run.data["source"]["unknown"] else None
    try:
        _, objects = copy_source(job, source)
        return packed(job, of, folder, source, objects, beside, c, cxx)
    finally:
        removed(folder / "work")
        if not removed(source):   # The package has all that a campaign needs.
            job.lacks("COPY_LEFT", f"The copy of the project in {source} could not be removed.")


def packed(job, of, folder, source, objects, beside, c, cxx):
    options, project, run = job.options, job.project, job.run
    line = options.get("command")
    if line is None:
        line, given = last_command(project, ("fuzz", "build"))
        if given:
            options["command_from"] = run.data["options"]["command_from"] = given.name
    if line and not job.secrets and records.HIDDEN in line:
        raise Problem("SECRET_NEEDED", f"The build command had a password or a token, which SPT does not keep. Give it again: spt run {'again ' + job.again.name if job.again else job.kind} -- {line}")
    if line and not options.get("command"):
        options["command"] = run.data["options"]["command"] = line
    line = line or detected(source, f"{TREE}/fuzz", source)[0][1]
    before, read = records.files_in(source), None if beside is None else records.read_beside_git(project, source, beside)
    env = [f"CC={c}", f"CXX={cxx}", f"MAKEFLAGS=CC={c} CXX={cxx}", "ASAN_OPTIONS=detect_leaks=0", "AFL_QUIET=1", *(["AFL_USE_ASAN=1"] if options["checks"] == "address" else [])]
    # The record and the logs beside it are not for the container.
    work = folder / "work"
    work.mkdir()
    place = {"mounts": [*project_mounts(project, source), bind(mounted(work, project, source), work, write=True)], "env": env, "workdir": project}
    stand_in, log = run_compiler.stand_in(work, c, cxx, COMPILERS[options["compiler"]][:2])
    try:
        code = job.step("Building it for the fuzzer", of, ["build", "--", "bash", "-c", line], **{**place, "mounts": [*place["mounts"], *stand_in]})
    finally:
        run_compiler.told(job, log, "The fuzzer's compiler")
    if code:
        if objects:
            without(job, objects)
        raise Problem("BUILD_FAILED", f"The build for the fuzzer failed with exit code {code}. The lines above say why.")
    if read is not None:
        run.data["source"].update(records.noted_beside_git(project, source, read))
    made = records.made_since(source, before)
    mixed(job, source, "the fuzzer's compiler")
    version = re.search(r"\d+\.\d+\.\d+", run.data["compiler"] or "")
    if version and (blind := run_compiler.others(source, version[0])):
        job.lacks("FUZZER_BLIND", f"The fuzzer can't see into {', '.join(list(blind)[:5])}{f' and {len(blind) - 5} more' if len(blind) > 5 else ''}: {next(iter(blind.values()))} made {'it' if len(blind) == 1 else 'them'}. "
                                  f"The project names that compiler itself{place_of(project)}.", at=list(blind)[:50])
    able = [row["path"] for row in made if fuzzable(source / row["path"])]
    wanted = choose(job, able, [row["path"] for row in made], project)
    options["program"] = wanted
    run.data["options"]["program"] = wanted
    run.data["made"] = [row for row in made if row["path"] == wanted]
    run.save()
    if job.step("Packing the program with its libraries", of, ["build", "--", "spt-fuzz-package", "--target", str(project / wanted), "--output", str(work / "package")], **place):
        raise Problem("NOT_PACKED", "The program could not be packed for the fuzzer. The lines above say why.")
    if (work / "package").is_symlink():
        raise Problem("NOT_PACKED", "The build put a link in the place of the package.")
    (work / "package").rename(folder / "package")
    return folder / "package"


def place_of(project, pattern=run_compiler.ANY):
    found = run_compiler.named_in(project, (TREE,), pattern)
    return f", in {', '.join(found[:5])}" if found else ""


def fuzzable(path):
    """Whether AFL++'s compiler built this program. A shared library has its mark too, and cannot be started."""
    try:
        data = path.read_bytes()
        return b"__AFL_SHM_ID" in data and ".so" not in path.name and starts(data) and fuzz_package.describe(path)["instrumentation"] == "afl"
    except (OSError, ValueError, records.struct.error):
        return False


def starts(data):
    """Whether a 64 bit program names the loader that starts it. A shared library does not."""
    table, = records.struct.unpack_from("<Q", data, 32)
    size, count = records.struct.unpack_from("<HH", data, 54)
    return any(records.struct.unpack_from("<I", data, table + number * size)[0] == 3 for number in range(count))


def choose(job, able, made, project):
    wanted, match = job.options.get("program"), []
    if wanted:
        match = [path for path in able if fits(wanted, path, project)]
        if len(match) == 1:
            return match[0]
        able = match or able
    elif len(able) == 1:
        job.say(f"The program is {able[0]}")
        return able[0]
    if not able:
        raise Problem("NOT_FOR_FUZZER", f"The build made {len(made)} programs, and none with the fuzzer's compiler. The project names another one itself{place_of(Path(project))}." if made else
                      "The build made no program.", made=made[:50])
    if (picked := job.pick("Which program?", able)) is not None:
        return picked
    raise Problem("WHICH_PROGRAM", f"{'No program' if wanted and not match else 'More than one program'} fits{f' {wanted}' if wanted else ''}. Name one of these: {', '.join(able[:20])}", choices=able)


def fits(wanted, path, project):
    """Whether a person means this program of the project: by its name alone, or by its path."""
    name = os.path.relpath(wanted, project) if os.path.isabs(wanted) else os.path.normpath(wanted)
    return path == name or "/" not in name and Path(path).name == name


def seeds(job):
    """A folder with inputs to start from: the one that is named, or one that has a usual name."""
    if named := job.options.get("inputs"):
        folder = Path(named)
        if not folder.is_dir() or not any(folder.iterdir()):
            raise Problem("NO_INPUTS", f"{folder} is no folder with files in it.")
        return folder

    def filled(folder):
        with contextlib.suppress(OSError):   # Nobody asked for it, so one that is closed to this user is like none.
            return folder.is_dir() and any(folder.iterdir())
    found = next((job.project / name for name in SEEDS if filled(job.project / name)), None)
    if found and run_guard.strict():
        run_guard.guard.inside(found, "The folder")
    return found


def campaign(run):
    """The first run of a campaign, whose folder has the package and the state."""
    return records.read(run.folder.parent) if run.goes_inside else run


def package_of(first):
    """The program of a campaign as it was packed."""
    folder = first.folder / "package"
    if not (folder / fuzz_package.MANIFEST).is_file():
        raise Problem("PACKAGE_GONE", f"The program of {first.name} is not in {folder} any more. Start a new campaign: spt run fuzz")
    return folder


# What a program lacks since its build, also in each later run that takes it as it is.
OF_PROGRAM = ("NOT_COPIED", "NOT_BUILT_AGAIN", "FUZZER_BLIND")


def taken(job, first):
    """The program of an earlier campaign for this run, with what it lacks and what it was built from."""
    package = package_of(first)
    job.gaps += [gap for gap in first.data["gaps"] if gap["code"] in OF_PROGRAM]
    if job.run:
        job.run.data["source"].update({name: first.data["source"][name] for name in ("ignored", "ignored_total", "ignored_rest")})
    return package


def other_source(run):
    """What is not as it was in this run in the files of the project, in words for a sentence, or "" if nothing is."""
    names = records.changed_since(run)
    if names is None:
        return "source, or nobody can say it"
    return f"source ({', '.join(names[:3])}{f' and {len(names) - 3} more' if len(names) > 3 else ''})" if names else ""


def built_in(run):
    return next(row["id"] for row in run.data["images"] if row["for"] == "build")


def parts(first):
    """A campaign and the runs that went on with it."""
    return [first, *(records.read(folder) for folder in records.folders(first.folder) if folder.name.startswith("fuzz-"))]


def allowed(first):
    """How many seconds the fuzzer allows for an input of this campaign, as its newest run says, because a project can change that. None if no run says it."""
    found = None
    for part in parts(first):
        about = loaded(part.output / "results/fuzzing/normalized/fuzz-campaign.json")
        with contextlib.suppress(KeyError, TypeError, ValueError):   # A run that was killed has no result, or half of one.
            found = f"{about['engine_options']['allowed_seconds']:g}"
    return found


def newest(job, images, start):
    """The newest campaign of this program, and what is not as it was then, which is "" if its source, its build, the choices and the inputs to start with are the same."""
    wanted = job.options.get("program")
    for run in reversed(records.every(job.project)):
        if run.kind != "fuzz" or run.problem or run.goes_inside or run.data["project"] != str(job.project) or not (run.folder / "state/campaign-state.json").is_file():
            continue
        was = run.data["options"]
        if wanted and not fits(wanted, was.get("program") or "", job.project):
            continue
        other = [text for name, text in (("compiler", "compiler"), ("checks", "choice of checks")) if was[name] != job.options[name]]
        other += ["command that builds it"] * (job.options.get("command") not in (None, was.get("command")))
        other += ["image"] * ([row["id"] for row in run.data["images"]] != [row["id"] for row in images])
        # A campaign that got a folder by name goes on without that name too.
        asked = start and (job.options.get("inputs") or not was.get("inputs"))
        other += [f"inputs in {start}"] * bool(asked and records.contents(start)["sha256"] not in [row["sha256"] for row in run.data["inputs"]])
        return run, ", ".join(text for text in (*other, other_source(run)) if text)
    return None, ""


def fuzz(job):
    options, project = job.options, job.project
    builder, fuzzer = job.image("build", lambda: build_image(project)), job.image("fuzz", lambda: image("fuzz", own("qa-native")))
    before, other, package, made, facts, start = None, "", None, [], {}, seeds(job)
    if job.again:
        first = campaign(job.again)
        was = first.data
        if options.get("command") is None:
            options.update(command=was["options"].get("command") or "", command_from=first.name)   # "": by what SPT finds, as that one
        # Another compiler, check or command is another program. Otherwise it is the one of that campaign, with the source that it was built from.
        if all((was["options"].get(name) or "") == (options.get(name) or "") for name in ("compiler", "checks", "command")) and built_in(first) == builder["id"]:
            package, made, facts = taken(job, first), was["made"], {"source": was["source"]}
        if was["goes_on_from"]:
            before = next((run for run in records.every(project) if run.id == was["goes_on_from"] and (run.folder / "state").is_dir()), None)
            if before is None:
                job.lacks("START_GONE", f"{first.name.capitalize()} started with the inputs of an earlier campaign, which is not here any more.")
    elif not options["new"]:
        before, other = newest(job, [builder, fuzzer], start)
        if before and any(records.state(part) == "running" for part in parts(before)):
            raise Problem("RUNNING", f"{before.name.capitalize()} fuzzes this program now. Stop it first, or wait for its end.")
    same = bool(before) and not other and not job.again
    if start and not same and (before or not options.get("inputs")):
        job.say(f"Starting with the inputs in {start}")
    c = COMPILERS[options["compiler"]][0]
    run = job.begin([builder, fuzzer], on=before if same else None, compiler=compiler_line(builder, c), **facts)
    if before and not same:
        run.data["goes_on_from"] = before.id
        run.save()
    if same:
        job.say(f"The source is the same, so this goes on with {before.name}")
        first, options["program"] = before, before.data["options"]["program"]
        run.data["options"]["program"] = options["program"]
        taken(job, first)
    else:
        first = run
        if package:
            shutil.copytree(package, run.folder / "package", symlinks=True)
            run.data["made"] = made
            run.save()
        else:
            if before and not job.again:
                job.say(f"What is not as it was in {before.name}: {other}. So this builds the program, and starts with the inputs that {before.name} found")
            fuzz_build(job, builder, run.folder)
        (run.folder / "state").mkdir()
    chosen = settings(job, "fuzz")[1]
    mounts = [bind(first.folder / "package", "/workspace/package"), bind(first.folder / "state", "/state", write=True), bind(run.output, "/artifacts", write=True)]
    line = ["fuzz", "--engine", "afl", "--package", "/workspace/package", "--state-dir", "/state", "--settings", "/run-settings.toml" if chosen else "none"]
    if chosen:
        mounts.append(bind(run.folder / "spt.toml", "/run-settings.toml"))
    if same:
        line.append("--resume")
    elif start:
        job.used(start)
        mounts.append(bind(start, "/seeds"))
        line += ["--corpus", "/seeds"]
    else:
        line.append("--allow-default-seed")
        if not before:
            job.lacks("NO_INPUTS", f"There are no example inputs, so the fuzzer starts with one that means nothing. A few small files in {project / 'seeds'} make it much better.")
    if before and not same:
        mounts.append(bind(before.folder / "state", "/before"))
        line += ["--from-campaign", "/before"]
    if not options.get("time") and "timeout" not in chosen and not (sys.stdin.isatty() and sys.stderr.isatty() and not job.quiet):
        options["time"] = run.data["options"]["time"] = UNATTENDED
        job.say(f"It ends after {UNATTENDED}, because no person is here to stop it. --time 2h is another time.")
    for name, option in (("time", "--timeout"), ("cores", "--cores")):
        if options.get(name):
            line += [option, str(options[name])]
    code = job.step("Fuzzing", fuzzer, line, mounts=mounts, env=[f"JOB_ID={run.id}", f"SPT_REPLAY=cd {shlex.quote(str(job.project))} && spt run replay {run.name}"], more=["--ulimit", "core=1"], screen=True)
    run.end(*(("finished", 0) if code == 0 else ("failed", code, (loaded(run.output / "job-report.json").get("error") or {}).get("message") or "The campaign failed")))
    return 0 if code == 0 else 1


def replay(job):
    """Run what a campaign found once more: on the source of today, so that it shows whether a change helped."""
    options, project = job.options, job.project
    if job.again:
        # That campaign, also if a later one is here now.
        found = next((run for run in records.every(project) if run.id == job.again.data["goes_on_from"]), None)
        if found is None:
            raise Problem("NO_CAMPAIGN", f"The campaign of {job.again.name} is not here any more.")
    else:
        found = records.find([options["of"]] if options.get("of") else ["fuzz"], project)
    if found.kind != "fuzz":
        raise Problem("NO_CAMPAIGN", f"{found.name.capitalize()} is no fuzzing. Name one that is, such as: spt run replay fuzz 3")
    first = campaign(found)
    # The program that was fuzzed could write there, also a link in the place of a folder. Inputs that take too long come last, because only the first few of them are tried.
    crashes, places = [], [part.output.resolve() for part in parts(first)]
    for folder, root in [(root / "results/fuzzing/evidence" / name, root) for name in ("crashes", "hangs") for root in places]:
        if folder.resolve() != folder:
            raise Problem("NO_FILES", f"{folder} leads to another place, {folder.resolve()}, so nothing is taken from there.")
        crashes += [(path, root) for path in sorted(folder.glob("*")) if not path.is_symlink() and path.is_file()]
    if not crashes:
        raise Problem("NO_CRASHES", f"{first.name.capitalize()} found no crash, so there is nothing to replay.")
    builder, fuzzer = job.image("build", lambda: build_image(project)), job.image("fuzz", lambda: image("fuzz", own("qa-native")))
    options.update({name: first.data["options"][name] for name in ("program", "compiler", "checks")}, of=first.name)
    given = options.get("command") is not None and options["command"] != (first.data["options"].get("command") or "")
    if options.get("command") is None:
        options["command"] = first.data["options"].get("command") or ""   # Built as the campaign was.
    run = job.begin([builder, fuzzer], on=first, compiler=first.data["compiler"])
    other = "command that builds it" if given else "image" if built_in(first) != builder["id"] else other_source(first)
    if not other:
        job.say(f"The source is the same, so this takes the program of {first.name}")
        package = taken(job, first)
    else:
        job.say(f"What is not as it was in {first.name}: {other}. So this builds the program")
        package = fuzz_build(job, builder, run.folder)
    cases = run.folder / "cases"
    cases.mkdir()
    for number, (path, root) in enumerate(crashes, 1):
        copied(path, cases / f"{number:04d}-{path.name}"[:200], root)
    job.used(cases)
    limit = ["--slow-after", seconds] if (seconds := allowed(first)) else []
    code = job.step("Replaying the crashes", fuzzer, ["replay", "--package", "/workspace/package", "--cases", "/cases", "--settings", "none", "--max-timeouts", "3", *limit], env=[f"JOB_ID={run.id}"], more=["--ulimit", "core=1"], screen=True,
                    mounts=[bind(package, "/workspace/package"), bind(cases, "/cases"), bind(run.output, "/artifacts", write=True)])
    # 1 is the answer that an input still crashes, and no failure of the run. So is 2, if all that ran took too long.
    with contextlib.suppress(KeyError, TypeError):
        code = 1 if code == 2 and loaded(run.output / "job-report.json")["data"]["replay"]["timeout_count"] else code
    run.end(*(("finished", code) if code in (0, 1) else ("failed", code, "The replay failed")))
    return code


# Web app

def unit_tests(package):
    """The unit tests of a web project, as (command, whether it is Vitest), or None. Vitest says more when it is asked itself."""
    if "vitest" in browser_tests.packages(package):
        return ["npx", "--no-install", "vitest", "run", "--passWithNoTests", "--reporter=default", "--reporter=junit"], True
    scripts = package.get("scripts")
    line = scripts.get("test") if isinstance(scripts, dict) else None
    if not isinstance(line, str) or "playwright" in line or "no test specified" in line:
        return None
    return ["npm", "test"], False


LIVE = 5173   # Vite's own port, in the container. On this machine it is this one or the next free one.
LIVE_SECONDS = 120   # until the first answer
ASK_SECONDS = 60
# Docker opens no port of a container without a network, and the code of the project gets none. So it has a socket in a folder, and a second container,
# which runs nothing of the project, joins that to the port.
PAGE = """const net = require("net"), [log, port, ...line] = process.argv.slice(1);
const out = require("fs").openSync(log, "a");
require("child_process").spawn(line[0], line.slice(1), {stdio: ["ignore", out, out], env: {...process.env, NODE_OPTIONS: "--require=/reach.cjs"}}).on("error", () => process.exit(127)).on("exit", code => process.exit(code ?? 1));
net.createServer(one => { const other = net.connect(port, "127.0.0.1"); one.pipe(other).pipe(one); one.on("error", () => other.destroy()); other.on("error", () => one.destroy()); }).listen("/door/page");"""
DOOR = """const net = require("net"); let lost = 0;
net.createServer(one => { const other = net.connect("/door/page"); one.pipe(other).pipe(one); one.on("error", () => other.destroy()); other.on("error", () => one.destroy()); }).listen(+process.argv[1]);
setInterval(() => net.connect("/door/page").on("connect", function () { lost = 0; this.destroy(); }).on("error", () => { if (++lost > 2) process.exit(0); }), 2000);"""
VITE = ("vite.config.js", "vite.config.mjs", "vite.config.ts", "vite.config.mts", "vite.config.cjs", "vite.config.cts")


def is_live(run, project):
    """Whether this run shows the project now."""
    return run.kind == "web" and not run.problem and not run.data["ended"] and bool(run.data["options"].get("live")) and run.data["project"] == str(project) and records.state(run) == "running"


LOCAL = re.compile(rf"Local:\s+(https?)://[^\s/]+:{LIVE}(/[\w./~%-]*)")


def said(run):
    """What Vite said so far, without colours."""
    try:
        with spt_version.opened(run.output / "live.log", links=False) as stream:
            return re.sub(r"\x1b\[[\d;]*m", "", stream.read(1 << 16).decode("utf-8", "replace"))
    except OSError:
        return ""


def address_of(run):
    """Where the live page of a run is, by the command that started it and by what Vite said, or None."""
    words = run.data["steps"][-1]["command"] if run.data["steps"] else []
    port = next((match[1] for word in words if (match := re.fullmatch(rf"127\.0\.0\.1:(\d+):{LIVE}", word))), None)
    local = LOCAL.search(said(run)) if port else None
    return f"{local[1]}://127.0.0.1:{port}{local[2]}" if local else None


def answers_now(address):
    """Whether something answers at an address of this machine, whatever it says. No proxy of the person is asked."""
    place = urlsplit(address)
    try:
        link = http.client.HTTPSConnection(place.hostname, place.port, timeout=5, context=ssl._create_unverified_context()) if place.scheme == "https" else http.client.HTTPConnection(place.hostname, place.port, timeout=5)   # noqa: S323 - its own certificate, on this machine
        with contextlib.closing(link):
            link.request("GET", place.path)
            return bool(link.getresponse().status)
    except (OSError, http.client.HTTPException):
        return False


def free_port(first):
    for port in range(first, first + 100):
        with socket.socket() as one:
            one.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with contextlib.suppress(OSError):
                one.bind(("127.0.0.1", port))
                return port
    raise Problem("NO_PORT", f"The ports {first} to {first + 99} of this machine are all in use, so the page has no place. `spt run list` shows live pages that are still there.")


def live_mounts(project):
    """For an agent, a page that goes on can't change the project: nobody looks at what it leaves until it ends."""
    if not run_guard.strict():
        return project_mounts(project)
    return [bind(project, project), *([bind(project / "node_modules", project / "node_modules", write=True)] if (project / "node_modules").is_dir() else [])]


def web_image_of(job):
    if job.again and job.same_images and not any(row["for"] == "web" for row in job.again.data["images"]):
        raise Problem("IMAGE_GONE", f"{job.again.name.capitalize()} used the two frontend images of before 2.2.1, and now there is one. With --new-image it takes that one.")
    browser_tests.say_old_settings()
    return job.image("web", lambda: image("web", browser_tests.IMAGE))


def reaches(job, web_image):
    """Let the page reach the APIs that the app's settings name, if a person said yes to them. Gives back those addresses."""
    asked = job.run.folder / "asked"   # The code of the project can write there, so SPT only reads it.
    asked.mkdir()
    # A time limit in Node would not end settings that count for ever.
    code = job.step("Reading which API the page needs", web_image, ["timeout", "-k", "5", str(ASK_SECONDS), "node", "--input-type=module", "-e", live_api.ASK, "/asked/asked.json"], env=["HOME=/tmp"],
                    mounts=[*live_mounts(job.project), bind(asked, "/asked", write=True)], workdir=job.project)
    if code:
        job.lacks("API_NOT_READ", f"SPT could not learn from Vite which API this app needs{f' within {ASK_SECONDS} seconds' if code in (124, 137) else ''}, so the page reaches no API. The lines above say more, if it said anything.")
    named = [] if code else live_api.named(asked / "asked.json")
    new = [one for one in named if one not in run_guard.reached().get(str(job.project), [])]
    if new and run_guard.person() and job.pick(f"The settings of this app send calls to {' and '.join(new)}. May its live page reach {'that' if len(new) == 1 else 'them'}?", ["Yes", "No"]) == "Yes":
        run_guard.reach(job.project, new)
        new = []
    joined = [one for one in named if one not in new]
    job.run.data["reaches"] = {"joined": joined, "not_joined": new}
    job.run.save()
    if joined:
        job.say(f"The page reaches {', '.join(joined)}, as the app's settings name it, and nothing else")
    if new:
        job.lacks("API_NOT_ALLOWED", f"The page can't reach {', '.join(new)}, which the app's settings name, because no person has said yes to that yet. "
                  f"A person can do that once, in a terminal: spt run web --live --project {shlex.quote(str(job.project))}", at=new)
    return joined


def live(job):
    """Show a web app while somebody works on it: each saved change is there at once. A person ends it with Ctrl+C. For a program it goes on."""
    project = job.project
    if not any((project / name).is_file() for name in ("index.html", *VITE)):
        raise Problem("NO_PAGE", f"{project} has no index.html and no settings for Vite, so there is no page to show.")
    there = next((run for run in reversed(records.every(project)) if is_live(run, project) and address_of(run)), None)
    if there and not any(answers_now(address_of(there)) or time.sleep(1) for _ in range(3)):
        job.say(f"{there.name.capitalize()} does not answer any more, so it is ended")
        stop(there, lambda _: None)
    elif there and (there.data.get("reaches") or {}).get("not_joined") and run_guard.person() and not job.quiet:
        job.say(f"{there.name.capitalize()} shows it without its API. It is ended, so that you can choose that")
        stop(there, lambda _: None)
    elif there:
        job.run = there
        job.say(f"{there.name.capitalize()} shows it already. Nothing new was started")
        return 0
    web_image = web_image_of(job)
    job.only(f"build-{records.hashlib.sha256(str(project).encode()).hexdigest()[:12]}", builds(project), f"{project} is built")
    run = job.begin([web_image])

    def step(name, folder, _, command, *options):
        return job.step(name, web_image, command, mounts=project_mounts(folder), env=["HOME=/tmp"], more=options, workdir=folder)
    browser_tests.sealed = run_guard.guard.sealed if run_guard.strict() else browser_tests.sealed

    def lacks(gap):
        job.gaps.append(gap)
        job.say(gap["message"])
    try:
        browser_tests.ready(project, step, job.say, lambda question: job.pick(question, ["Yes", "No"]) == "Yes", lacks)
    except browser_tests.Problem as problem:
        raise Problem(problem.code, str(problem)) from None
    job.locks.pop().__exit__(None, None, None)   # It can be built and tested while it is shown.
    log, door = run.output / "live.log", run.folder / "door"
    door.mkdir()
    try:
        # No container can write into the run's own folder, and a link that one left would lead SPT to another file.
        reach = run.folder / "reach.cjs"
        reach.write_text(live_api.REACH, encoding="utf-8")
        joined = reaches(job, web_image)
        job.step("Starting the live page", web_image, ["node", "-e", PAGE, str(log), str(LIVE), "vite", "--host", "127.0.0.1", "--port", str(LIVE), "--strictPort", "--clearScreen", "false"], detached=True, env=["HOME=/tmp", f"SPT_REACHES={json.dumps({live_api.key(one): f'/door/api-{number}' for number, one in enumerate(joined)})}"],
                 mounts=[*live_mounts(project), bind(run.output, run.output, write=True), bind(door, "/door", write=True), bind(reach, "/reach.cjs")], workdir=project)
        shown(job, log, lambda: LOCAL.search(said(run)))
        for options, rows in live_api.ways(joined):
            job.step("Joining the page to its API", web_image, ["node", "-e", live_api.JOIN, "/output/live.log", *rows], detached=True, mounts=[bind(door, "/door", write=True), bind(run.output, "/output", write=True)], more=list(options))
        port = LIVE
        while True:
            port = free_port(port)
            try:   # Other machines can't reach 127.0.0.1.
                job.step("Opening its port on this machine", web_image, ["node", "-e", DOOR, str(LIVE)], detached=True, mounts=[bind(door, "/door")], more=["--network", "bridge", "-p", f"127.0.0.1:{port}:{LIVE}"])
                break
            except Problem as problem:
                # Docker can see a port in use that this user can't.
                if not re.search(r"port is already allocated|address already in use", str(problem)) or port >= LIVE + 99:
                    raise
                port += 1
        shown(job, log, lambda: (address := address_of(run)) and answers_now(address))
        address = address_of(run)
        job.say(f"The page is at {address}")
        if job.quiet or not (sys.stdin.isatty() and sys.stderr.isatty()):
            job.say(f"It stays there until you end it: spt run stop {run.name}")
            return 0
        job.say("Each change that you save shows there at once. Ctrl+C ends it")
        watched(job, log)
    except (Stopped, KeyboardInterrupt):
        job.say("Ending the live page")
        signal.signal(signal.SIGINT, signal.SIG_IGN)   # It takes a few seconds, and a second Ctrl+C would leave a container.
        ended(run, *(("finished", 0) if address_of(run) else ("stopped", 130, "It was stopped before the page was there")))
        return run.data["ended"]["exit_code"]
    except BaseException as error:
        ended(run, "failed", 1, str(error))
        raise
    return 0


def told(job, log, at):
    """Pass on what the page said since `at`, and give back where that ends."""
    with contextlib.suppress(OSError), spt_version.opened(log, links=False) as stream:
        stream.seek(at)
        new = stream.read(1 << 20)
        if new and not job.quiet:
            print(new.decode("utf-8", "replace"), end="", file=sys.stderr, flush=True)
        return at + len(new)
    return at


def shown(job, log, there):
    """Wait until the page is as far as `there` asks."""
    began = time.monotonic()
    while True:
        alive = records.living()
        if there():
            return
        if alive is not None and job.run.id not in alive:
            told(job, log, 0)
            try:
                lines = re.sub(r"\x1b\[[\d;]*m", "", records.end_of(log, 20000)).strip().splitlines()
                why = [one for one in lines if re.search(r"error\b", one, re.IGNORECASE)][:1] or lines[-1:]
            except OSError:
                why = []
            raise Problem("NO_LIVE_PAGE", f"The live page did not start{': ' + why[0].strip() if why else ''}. {log} has all that it said.")
        if time.monotonic() - began > LIVE_SECONDS:
            raise Problem("NO_LIVE_PAGE", f"The live page did not answer within {LIVE_SECONDS} seconds. {log} has what it said.")
        time.sleep(0.3)


def watched(job, log):
    """Show what the page says until somebody ends it."""
    at, run = 0, job.run
    while True:
        for _ in range(10):
            at = told(job, log, at)
            time.sleep(0.3)
        alive = records.living()
        if alive is not None and run.id not in alive:
            run.data = records.read(run.folder).data or run.data
            if not run.data["ended"]:
                raise Problem("LIVE_PAGE_ENDED", f"The live page ended by itself. {log} has what it said.")
            return


def ended(run, how="finished", code=0, message=None):
    """End what a run still has in Docker, and write down how it ended."""
    found = subprocess.run(["docker", "ps", "-q", "--filter", f"label={records.LABEL}={run.id}"], capture_output=True, text=True, start_new_session=True)
    if found.returncode:
        raise no_docker(found.stderr)
    if boxes := found.stdout.split():
        subprocess.run(["docker", "stop", "--time", str(5 if run.data["options"].get("live") else STOP_SECONDS), *boxes], capture_output=True, start_new_session=True)
    shutil.rmtree(run.folder / "door", ignore_errors=True)
    run.data = records.read(run.folder).data or run.data
    if not run.data["ended"]:
        run.end(how, code, message)


def stop(run, say):
    """End a run that works now, also one of a command that is gone. Gives back whether it was still at work."""
    state = records.state(run)
    if state == "unknown":
        raise Problem("NOT_HERE", f"{run.name} runs on {run.data['machine']['name']}, or Docker does not answer, so it can't be ended from here.")
    if state != "running":
        # Its record can say that it ended while Docker still has a container of it.
        if not run.data["ended"] or run.id not in (records.living() or ()):
            return False
        ended(run)
        return True
    say(f"Ending {run.name}")
    live, owner = run.data["options"].get("live"), run.data["process"]
    if records.process(owner["pid"]) == owner:
        try:
            os.kill(owner["pid"], signal.SIGTERM)   # It ends its container itself, and saves what it has.
        except PermissionError:
            raise Problem("NOT_YOURS", f"{run.name} belongs to another user.") from None
        until = time.monotonic() + STOP_SECONDS + 60
        while time.monotonic() < until and records.process(owner["pid"]) == owner:
            time.sleep(0.2)
    ended(run, *(("finished", 0) if live else ("stopped", 130, "It was stopped")))
    return True


def web(job):
    """Install, run the unit tests, build, and test in both browsers. `spt browser-tests` has the same steps without a record."""
    project = job.project
    if not browser_tests.is_project(project):
        sample = ROOT / "examples/react-app"
        # The line is there only if it overwrites nothing.
        start = "" if not sample.is_dir() or any((project / one.name).exists() for one in sample.iterdir()) else \
            f" SPT's sample app is a start that passes: cp -R {shlex.quote(str(sample))}/. {shlex.quote(str(project))}"
        raise Problem("NO_WEB_PROJECT", f"{project} is no web project: it has no index.html, no settings for Playwright, and its package.json names neither Vite nor Playwright.{start}")
    if job.options.get("live"):
        return live(job)
    web_image = web_image_of(job)
    job.only(f"build-{records.hashlib.sha256(str(project).encode()).hexdigest()[:12]}", builds(project), f"{project} is built")
    run, failed = job.begin([web_image]), []
    browser_tests.sealed = run_guard.guard.sealed if run_guard.strict() else browser_tests.sealed

    def start(name, folder, _, command, *options):
        return job.step(name, web_image, command, mounts=project_mounts(folder), env=["HOME=/tmp"], more=options, workdir=folder)

    def units(package):
        found = unit_tests(package)
        if found and job.step("Running the unit tests", web_image, [*found[0], *([f"--outputFile.junit={run.output}/tests.xml"] if found[1] else [])], env=["HOME=/tmp", "CI=1"],
                              mounts=[*project_mounts(project), bind(run.output, run.output, write=True)], workdir=project):
            failed.append("unit tests")
    try:
        # Without a person, nothing that is installed is replaced, and the answer says what differs.
        data, code = browser_tests.tested(project, None, [], lambda text: None if text == (run.data["steps"] or [{}])[-1].get("name") else job.say(text), lambda question: job.pick(question, ["Yes", "No"]) == "Yes", job.gaps,
                                          start=start, installed=units, kept=run.output)
    except browser_tests.Problem as problem:
        raise Problem(problem.code, str(problem)) from None
    names = browser_tests.kept_as(project, loaded(run.output / "browser-tests.json"))
    if len(names) > 1:
        (run.output / "screenshots").mkdir()   # The tests could write there. If they left a link, this fails, and nothing is written where it leads.
    for name, place in (("report", data["report"] and Path(data["report"]).parent), *((names.get(one), one) for one in data["all_results"])):
        if place and name:
            # The next run writes over these in the project.
            run_guard.copy_tree(Path(place).resolve(), run.output / name, run_guard.place(project))
    if code:
        failed.append("browser tests")
    run.end(*(("failed", code or 1, f"The {' and the '.join(failed)} failed") if failed else ("finished", 0, None if data["passed"] else "No browser test ran")))
    return 1 if failed else 0


# A command of one's own, once

# For each image: what it is for, how to find it, and programs that the other one lacks.
IMAGES = {"web": ("web apps", lambda project: image("web", browser_tests.IMAGE), "npm|npx|node"), "build": ("C and C++", build_image, r"cmake|ctest|make|gcc|g\+\+|clang")}
SERVER = re.compile(r"(?:npx (?:-\S+ )*)?vite(?: (?:dev|serve|preview))?(?: -.*)?")   # Not `vite build`.
HERE = re.compile(r"<<-?[ \t]*(['\"]?)(\w+)\1([^\n]*)\n.*?\n[ \t]*\2[ \t]*$", re.DOTALL | re.MULTILINE)   # A text in a script, such as its help.
# How Bash, make, xargs, Node, env and Python say that a program is not there.
MISSING = re.compile(r"(?:^|[\s:])([\w.+-]+): [Cc]ommand not found|(?:make(?:\[\d+\])?|xargs): ([\w.+-]+): No such file|spawn ([\w.+-]+) ENOENT|env: \W([\w.+-]+)\W: No such file|No such file or directory: '([\w.+-]+)'$", re.MULTILINE)


def command(job):
    """Do a command as it is, once. The next builds know nothing of it, and only its author knows what it checked."""
    options, project, folder, line = job.options, job.project, Path(job.options["folder"]), job.options["command"]
    if not line.strip():
        raise Problem("NO_COMMAND", "Name the command, such as: spt run npm test")
    if not folder.is_dir():
        raise Problem("NO_FOLDER", f"{folder} is no folder any more.")
    if job.again and records.HIDDEN in line:
        raise Problem("SECRET_NEEDED", f"The command had a password or a token, which SPT does not keep. Give it again: spt run again {job.again.name} -- {typed(line)}")
    app = next((place for place in (folder, *folder.parents) if place.is_relative_to(project) and (place / "package.json").is_file()), None)
    scripts = scripts_of(app)
    words = [*itertools.dropwhile(lambda word: re.match(r"\w+=", word), first_words(line)), ""]
    script = next(word for word in words[1:] if not word.startswith("-")) if words[0] in ("bash", "sh") else words[0]
    text = script_text(folder / script, project) if script else ""
    if (own := calls(HERE.sub(r"\3", text), "spt")) and not re.search(r"\b(?:command -v|which|type|hash) +spt\b", text):
        raise Problem("CALLS_SPT", f"{script} calls spt itself, so it belongs on this machine and not in an image. Nothing was started. Type it without `spt run`: {line}\n"
                                   f"In the sandbox of Codex or Claude Code, type only the line in it: {own}")
    if serves(line, scripts):
        raise Problem("NO_ADDRESS", f"{line} starts a server, and no browser can open its address, because the container has no network. This shows the page: spt run web --live")
    found = image_with(job, words[0], f"{line}\n{text}", app)
    if not found:   # Only the project can know this name.
        rest = line.removeprefix(words[0])   # `os.path` also takes a word that is too long for the name of a file.
        right = (f"./{line}" if os.path.isfile(folder / words[0]) else f"npm run {words[0]}{' --' * rest.startswith(' -')}{rest}" if words[0] in scripts else
                 f"npx {line}" if app and os.path.exists(app / "node_modules/.bin" / words[0]) else None)
        if not right or rest == line:
            raise Problem("INVALID_ARGUMENTS", f"There is no `spt run {words[0]}`: SPT has no such job, and its images and this project have no program of that name. {job.meant or 'What there is: spt run --help'}")
        job.say(f"This is taken as: {right}")
        options["command"] = right
        return command(job)
    options["in"], of = found
    if options.get("stdin"):   # Of the run that is done again.
        raise Problem("INPUT_NEEDED", f"It got a text from a pipe or a file, which SPT does not keep. Type it with that text once more: spt run {typed(line)}")
    if reads := given(job):
        options["stdin"] = True
    run = job.begin([of])
    # The image for C and C++ sets up its surroundings with `build --`. A browser keeps large pictures in the shared memory.
    # npx would try a registry for a minute. With `offline` in its place, `npm audit` asks nobody, finds 0 vulnerabilities and ends with 0.
    begin, more = ([], ["PLAYWRIGHT_HTML_OPEN=never", "npm_config_fetch_retries=0"]) if options["in"] == "web" else (["build", "--"], [])
    # Docker keeps no order between the two streams of a container. So only who reads them apart gets two.
    apart = not job.quiet and kept_apart()
    shell = ["bash", "-c", line] if apart else ["bash", "-c", 'exec bash -c "$0" 2>&1', line]
    code = job.step(f"Running it in the image {of['name'].rpartition('/')[2].partition(':')[0]}", of, [*begin, *shell], mounts=project_mounts(project), env=["HOME=/tmp", *more], workdir=folder,
                    more=["--shm-size", browser_tests.MEMORY], screen=run_guard.person(), apart=apart, given=reads)
    if code == 130:
        raise Stopped
    if code and (told := advice(job, typed(run.data["options"]["command"]), script, text, app, code)):
        job.gaps.append(answer.gap(*told))
    run.end("failed" if code else "finished", code)
    return code


def calls(text, programs):
    """The first command in the text of a shell script that starts one of these programs, or None. What is in quotes or in a comment starts nothing."""
    for line in text.replace("\\\n", " ").splitlines():
        bare = re.split(r"(?:^|\s)#", re.sub(r"\"[^\"]*\"|'[^']*'", lambda quoted: "_" * len(quoted[0]), line))[0]
        if found := re.search(rf"(?:^|[;&|({{!`]|\b(?:then|do|else|if|while|until)\b)\s*(?:(?:exec|time|sudo|command|env|nohup|timeout\s+\S+|\w+=\S*)\s+)*((?:{programs})(?![\w./-])[^;&|)`]*)", bare):
            return line[found.start(1):found.end(1)].strip()
    return None


def script_text(path, project):
    """What a shell script of the project says, or "" if this is none."""
    text = ""
    with contextlib.suppress(OSError), run_guard.held(path, run_guard.place(project)) as handle, open(handle, "rb", closefd=False) as stream:
        text = stream.read(1 << 20).decode("utf-8", "replace") if stat.S_ISREG(os.fstat(handle).st_mode) else ""
    return text if re.match(r"#!.*sh\b|(?!#!)", text) and "\0" not in text else ""


def first_words(line):
    """The first command of a line for the shell, as a list. [] if it begins with a bracket, or has a quote too few."""
    parts = shlex.shlex(line, posix=True, punctuation_chars=True)
    parts.whitespace_split = True
    with contextlib.suppress(ValueError):
        return list(itertools.takewhile(lambda word: not re.fullmatch("[();<>|&]+", word), parts))
    return []


def serves(line, scripts, seen=()):
    """Whether a line ends with Vite as a server, as far as it and package.json say it. What goes on behind a `&`, such as tests, ends it."""
    last = re.sub(r"^(?:\w+=\S* +)*", "", re.split(r"&&|;|(?<!>)&(?!>)", line.rstrip("& "))[-1].strip())
    if re.search(r" (?:-h|--help|-v|--version)$", last):   # It only prints something.
        return False
    if (found := re.match(r"npm (?:(?:run|-\S+) )*([\w:.-]+)", last)) and found[1] in scripts and found[1] not in seen:
        return serves(scripts[found[1]], scripts, (*seen, found[1]))
    return bool(SERVER.fullmatch(last))


def uninstalled(app, project):
    """Whether a package.json names packages, and none is installed in its folder or above, where Node looks too. Vite makes a folder with a dot there by itself."""
    with contextlib.suppress(browser_tests.Problem):
        package = browser_tests.read(app / "package.json")
        return bool(browser_tests.packages(package) or package.get("workspaces")) and not any(
            any((place / "node_modules").glob("[!.]*")) for place in (app, *app.parents) if place.is_relative_to(project))
    return False


def scripts_of(app):
    """The scripts of a package.json, or {}."""
    with contextlib.suppress(browser_tests.Problem, AttributeError):
        return {name: str(line) for name, line in browser_tests.read(app / "package.json").get("scripts", {}).items()} if app else {}
    return {}


def typed(line):
    """A command as somebody types it after `spt run`."""
    return line if shlex.join(records.words(line)) == line else shlex.quote(line)


def has(of, program, how="command -v"):
    """Whether an image has this program. `type -P` finds files alone, and no words of the shell such as `test`."""
    line = ["docker", "run", "--rm", "--pull=never", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--entrypoint", "bash", of["id"],
            "-c", f'{how} -- "$1"', "bash", program]
    done = subprocess.run(line, capture_output=True, text=True)
    if done.returncode == 125:
        raise not_started(line, done.stderr)
    return done.returncode == 0


def image_with(job, word, text, app):
    """The image for a command, as (kind, image): the one that a person names, that has the program, that has what a script calls, or that fits the project. None if nobody has the program."""
    kinds = [job.options["in"]] if job.options.get("in") else sorted(IMAGES, key=lambda kind: (not calls(text, IMAGES[kind][2]), (kind == "web") != bool(app)))

    def found(kind, bring=True):
        return kind, job.image(kind, lambda: IMAGES[kind][1](job.project), bring)
    if len(kinds) == 1 or not word or "/" in word or re.fullmatch(IMAGES[kinds[0]][2], word):
        return found(kinds[0])
    for kind in kinds:
        try:
            if has((one := found(kind, bring=False))[1], word):
                return one
        except Problem as problem:   # It is not here, or an agent may not use it. If no container can start, nobody knows what the images have.
            if problem.code in ("NO_DOCKER", "DOCKER_FAILED", "PROJECT_CLOSED", "RESULTS_CLOSED"):
                raise
    return one if not job.meant and has((one := found(kinds[0]))[1], word) else None


def fed():
    """Whether our standard input is a pipe or a file. A socket is none: Claude Code gives an open one to each command."""
    with contextlib.suppress(OSError, ValueError, AttributeError):
        kind = os.fstat(sys.stdin.fileno()).st_mode
        return stat.S_ISFIFO(kind) or stat.S_ISREG(kind)
    return False


def given(job):
    """Whether our standard input is for this command: a pipe, or a file from its start, as in `spt run bash << END`. Without it the program would read nothing and end well.
    Docker takes all of it at once. So what the shell above us reads too stays there: in a loop, it has the lines of the next turns."""
    if not fed():
        return False
    with contextlib.suppress(OSError):
        here, pipe = sys.stdin.fileno(), select.poll()
        ours = os.fstat(here)
        piped = stat.S_ISFIFO(ours.st_mode)
        read = 0 if piped else os.lseek(here, 0, os.SEEK_CUR)   # So much of a file, somebody has read before us.
        if not read and not shared(ours):
            return True
        pipe.register(here, select.POLLIN)
        ended = read >= ours.st_size if read else [what for _, what in pipe.poll(0)] == [select.POLLHUP]   # What is not there yet can still come.
        if not ended:
            job.say("What runs this reads from the same place. So a text in it stays there, as a loop needs it. To give it to the command: cat | spt run ...")
    return False


def shared(ours):
    """Whether what started us reads from there too. `timeout` and `time` only hand it on."""
    above = os.getppid()
    with contextlib.suppress(OSError):   # A program of another user does not show what it reads.
        while os.path.samestat(ours, os.stat(f"/proc/{above}/fd/0")):
            if Path(f"/proc/{above}/comm").read_text(encoding="utf-8", errors="replace").strip() not in ("timeout", "time"):
                return True
            above = int(Path(f"/proc/{above}/stat").read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()[1])
    return False


def kept_apart():
    """Whether our standard output and our standard error go to two places."""
    with contextlib.suppress(OSError, ValueError, AttributeError):
        return not os.path.sameopenfile(sys.stdout.fileno(), sys.stderr.fileno())
    return False


def advice(job, line, script, text, app, code):
    """What helps after a failure that SPT knows, as (code, text), or None."""
    said, text, folder = None, f"{line}\n{text}", Path(job.options["folder"])
    with contextlib.suppress(OSError):
        said = re.sub(r"\x1b\[[\d;]*m", "", records.end_of(job.log, 20000))
    unseen, said = said is None, said or ""   # What had the terminal of a person left no log.
    missing = ([name for found in MISSING.findall(said) for name in found if name] or [""])[-1]
    other = "build" if job.options["in"] == "web" else "web"
    if "Failed to install browsers" in said or unseen and "playwright install" in text:
        return "BROWSERS_ARE_HERE", "Chromium and Firefox are in this image already, and it has no network to fetch others. Without `playwright install`, it goes on."
    if missing in ("spt", "docker", "podman"):
        return "CALLS_HOST", f"Something in it calls {missing}, which the image does not have. That line belongs on this machine, without `spt run`."
    if app and other == "build" and uninstalled(app, job.project) and (code in (1, 127) if unseen else re.search("not found|ENOTFOUND|ENOTCACHED|MODULE_NOT_FOUND", said)) and calls(text, IMAGES["web"][2]) and not re.search(r"\bnpm (?:ci|i|install)\b", text):
        locked = any((app / name).is_file() for name in ("package-lock.json", "npm-shrinkwrap.json"))
        return "NOT_INSTALLED", f"The packages of {app / 'package.json'} are not installed yet. This does it: spt run npm {'ci' if locked else 'install'}"
    with contextlib.suppress(Problem):
        here = job.options["in"]
        if missing and not has(job.image(here, lambda: IMAGES[here][1](job.project), bring=False), missing, "type -P") and has(job.image(other, lambda: IMAGES[other][1](job.project), bring=False), missing, "type -P"):
            both = calls(text, IMAGES[here][2])   # The other image lacks this.
            return "OTHER_IMAGE", f"{missing} is in SPT's image for {IMAGES[other][0]}" + (f", and `{both}` needs this one. So it has to be two commands." if both else f": spt run --in {other} {line}")
    if re.search(r"(?i)\.git\b.*read-only file system|read-only file system.*\.git\b", said):
        return "GIT_IS_KEPT", "Something in it writes into .git, which can't be changed from here, because what is there can start on this machine. If a script of package.json does that, such as `prepare`, this goes on without it: spt run npm ci --ignore-scripts"
    if re.search(r"ENOTFOUND|ENOTCACHED|EAI_AGAIN|ould not resolve host|name resolution", said):
        return "NO_NETWORK", "The container has no network. It has only what is in the project and in the image."
    if code == 127 and os.path.isfile(folder / script) and not (folder / script).resolve().is_relative_to(job.project.resolve()):
        return "OUTSIDE", f"{script} is not in the project {job.project}, and the container has only that folder."
    return None


JOBS = {"web": web, "build": build, "scan": scan, "export": export, "fuzz": fuzz, "replay": replay, "command": command}


def start(kind, project, options, *, say, again=None, **more):
    """Do a job to its end. Gives back (job, exit code). `job.run` is its record, and `job.gaps` what its result lacks."""
    run_guard.job(kind, project, options)
    tried, looked = {}, {}
    while True:
        job = Job(kind, project, options, say=say, again=again, **more)
        job.tried, job.looked = tried, looked
        try:
            done = once(job)
        except Problem as problem:
            added = problem.code == "BUILD_FAILED" and completed(job)
            if added is None:
                return job, 130
            if not added:
                raise
        else:
            added = kind == "build" and done == 1 and completed(job)
            if not added:
                return job, 130 if added is None else done
        more["same_images"] = False   # The image has more now.
        say(f"Once more, with the new image: {kind}")


def completed(job):
    """Whether the image has more now, or None if a person stopped it."""
    try:
        with caught():
            return repairs.complete(job)
    except (Stopped, KeyboardInterrupt):
        return None   # The image of before is still the one of the project.


def once(job):
    mask = os.umask(0o077)
    os.umask(mask)
    try:
        with caught():
            return JOBS[job.kind](job)
    except (Stopped, KeyboardInterrupt):
        if job.run and not job.run.data["ended"]:
            job.run.end("stopped", 130, "It was stopped")
        return 130
    except BaseException as error:
        if job.run and not job.run.data["ended"]:
            job.run.end("failed", 2, records.scrubbed(str(error), job.secrets))
        error.job = job  # ty: ignore[unresolved-attribute] - the caller shows the run with the reason
        raise
    finally:
        os.umask(mask)   # See repairs.reach().
        for lock in job.locks:
            lock.__exit__(None, None, None)
