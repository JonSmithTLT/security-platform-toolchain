#!/usr/bin/env python3
"""Verify the build mode of a supplied local Native image, and the example project image built on top of it.
With --offline-rebuild, rebuild both from a local repository instead, without network access."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import jobs as job_files  # noqa: E402  (checks each report and heartbeat against the promised form)

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples"
HARDENED = ("--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--network=none")
# A CI node's user and a developer. The image's /etc/passwd knows neither number.
CI_USER, DEVELOPER = (23456, 23457), (54321, 54322)
STOPPED = 78
READELF = "/opt/rh/gcc-toolset-16/root/usr/bin/readelf"


def require(condition, reason):
    if not condition:
        raise SystemExit(f"Native build qualification failed: {reason}")


class Runner:
    """Start containers for one engine. With Podman every container ID stands for the calling user."""

    def __init__(self, engine, image, work):
        self.engine, self.image, self.work = engine, image, work
        self.me = (os.getuid(), os.getgid())

    def identity(self, user):
        uid, gid = user
        mapped = [f"--userns=keep-id:uid={uid},gid={gid}"] if self.engine == "podman" else []
        return [*mapped, "--user", f"{uid}:{gid}"]

    def container(self, project, flags, *arguments, image=None, timeout=300):
        """Run the image. Without a project nothing is mounted."""
        mount = ["-v", f"{project}:{project}:Z", "-w", str(project)] if project else []
        return subprocess.run(
            [self.engine, "run", "--rm", "--init", "--pull=never", *mount, *flags, image or self.image, *arguments],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
            timeout=timeout,
        )

    def build(self, project, user, *command, flags=(), image=None):
        return self.container(project, [*self.identity(user), *flags], "build", "--", *command, image=image)

    def owner(self, user):
        return self.me if self.engine == "podman" else user

    def give(self, path, user):
        """Hand a directory to another user, as a checkout by that user would be. Docker's root can do it."""
        if self.owner(user) != self.me:
            done = self.container(path, ["--user", "0:0", "--entrypoint", "chown"], "-R", "{}:{}".format(*user), ".")
            require(done.returncode == 0, f"could not prepare {path}: {done.stderr}")

    def give_back(self):
        """Let the caller delete the work directory, also after a failed check."""
        if self.engine == "docker":
            self.container(self.work, ["--user", "0:0", "--entrypoint", "chown"], "-R", "{}:{}".format(*self.me), ".")

    def project(self, name, user, source=None):
        path = self.work / name
        if source:
            shutil.copytree(source, path)
        else:
            path.mkdir()
        path.chmod(0o755)
        self.give(path, user)
        return path


def require_success(run, what):
    require(run.returncode == 0, f"{what}: exit {run.returncode}\n{run.stdout[-2000:]}\n{run.stderr[-2000:]}")


def require_owner(path, owner):
    for item in (path, *path.rglob("*")):
        info = item.lstat()
        require((info.st_uid, info.st_gid) == owner, f"{item} belongs to {info.st_uid}:{info.st_gid}, not {owner}")


def require_source_path(runner, project, user, program, source, image=None):
    """The debug information must name the project's real path, so that debuggers and reports find the source."""
    shown = runner.container(project, [*runner.identity(user), "--entrypoint", READELF],
                             "--debug-dump=info", "--dwarf-depth=1", program, image=image)
    require_success(shown, "readelf")
    names = [line.rsplit(": ", 1)[-1].strip() for line in shown.stdout.splitlines() if "DW_AT_name" in line]
    require(f"{project}/{source}" in names, f"debug paths are {names}, expected {project}/{source}")


USER_CHECK = r"""
set -euo pipefail
[[ $(id -u):$(id -g) == "$1" ]]
[[ -d $HOME && $HOME != "$PWD" ]]
touch "$HOME/probe" /tmp/probe
[[ -n $USER && -n $LOGNAME ]]
[[ $(python3.12 -c 'import getpass; print(getpass.getuser())') == "$LOGNAME" ]]
cmake --preset debug
cmake --build --preset debug
ctest --preset debug --no-tests=error
mkdir -p made/deeper
echo text > made/deeper/file
[[ $(stat -c %a made/deeper/file) == 644 ]]
"""


def check_users(runner):
    """Build in the mounted project as two users, with and without the hardened flags."""
    for label, user in (("ci-user", CI_USER), ("developer", DEVELOPER)):
        if runner.engine == "docker":
            # For its own ID, the user would get the name that SPT makes up.
            known = runner.container(None, ["--user", "0:0", "--entrypoint", "getent"], "passwd", str(user[0]))
            require(known.returncode == 2, f"the image knows uid {user[0]}, choose another")
        for mode, flags in (("hardened", HARDENED), ("plain", ())):
            print(f"Checking {label}-{mode}", flush=True)
            project = runner.project(f"{label}-{mode}", user, EXAMPLES / "native-ci")
            before = {path.relative_to(project) for path in project.rglob("*")}
            run = runner.build(project, user, "bash", "-c", USER_CHECK, "check", "{}:{}".format(*user), flags=flags)
            require_success(run, f"{label}-{mode}")
            require("100% tests passed" in run.stdout and not run.stderr, f"unexpected output: {run.stderr}")
            require(before < {path.relative_to(project) for path in project.rglob("*")}, "sources or results missing")
            require_owner(project, runner.owner(user))
            require_source_path(runner, project, user, "build/debug/example", "main.cpp")
            # The same user removes everything, without chmod and without root.
            removed = runner.container(project, [*runner.identity(user), "--cap-drop=ALL", "--entrypoint", "bash"],
                                       "-c", "shopt -s dotglob; rm -rf -- *")
            require_success(removed, "deleting the results")
            require(not any(project.iterdir()), "files remain")


def check_command(runner):
    """The command gets its own exit code, arguments, environment and signals."""
    print("Checking exit codes, environment and signals", flush=True)
    project, me = runner.project("command", runner.me), runner.me
    for code in (0, 1, 37, 255):
        run = runner.build(project, me, "bash", "-c", f"exit {code}")
        require(run.returncode == code, f"exit {code} became {run.returncode}")
    run = runner.build(project, me, "printf", "<%s>", "two words", "--", "", "$HOME")
    require(run.stdout == "<two words><--><><$HOME>", f"arguments changed: {run.stdout}")
    for command, code in (("no-such-command", 127), ("/etc/passwd", 126)):
        run = runner.build(project, me, command)
        require(run.returncode == code and "cannot run" in run.stderr, f"{command}: {run.returncode} {run.stderr}")

    # Compare with the same image without the entrypoint. Only a user name may be added.
    given = [*runner.identity(me), "-e", "TEAM=a b", "-e", "HOSTNAME=builder"]
    plain = runner.container(project, [*given, "--entrypoint", "env"]).stdout.splitlines()
    seen = runner.container(project, given, "build", "--", "env").stdout.splitlines()
    added = set(seen) - set(plain)
    require(set(plain) <= set(seen) and "TEAM=a b" in seen
            and {line.split("=")[0] for line in added} == {"USER", "LOGNAME"}, f"environment changed: {added}")
    run = runner.build(project, me, "bash", "-c", "set -o pipefail; yes | head -n 1")
    require(run.returncode == 141 and not run.stderr, f"SIGPIPE is not the default: {run.returncode} {run.stderr}")
    # A HOME that cannot be used is replaced, for example one passed on from the host.
    run = runner.build(project, me, "bash", "-c", 'touch "$HOME/probe"; echo "$HOME"', flags=["-e", "HOME=/home/dev"])
    require(run.returncode == 0 and run.stdout.startswith("/tmp/home-"), f"no writable HOME: {run.stdout}")


def check_stop(runner):
    """An aborted job must end promptly, also while a script waits for a program, and a trap must run."""
    docker = runner.engine == "docker"
    stop = ("stop", "--time", "20")
    # Podman's --init signals only the script. There bash handles the trap in time only during "wait".
    child = "sleep 300" if docker else "sleep 300 & wait"
    cases = [
        ("stop", stop, "touch started; sleep 300; touch finished", 143),
        ("stop-handled", stop, f"trap 'touch handled; exit 42' TERM; touch started; {child}", 42),
    ]
    if docker:  # The signal that the docker client passes on for Ctrl-C.
        cases.append(("interrupt", ("kill", "--signal", "INT"), "touch started; sleep 300; touch finished", 130))
    for name, request, script, code in cases:
        print(f"Checking {name}", flush=True)
        project = runner.project(name, runner.me)
        container = f"native-{name}-{uuid.uuid4().hex[:12]}"
        subprocess.run(
            [runner.engine, "run", "--detach", "--init", "--pull=never", "--name", container,
             *runner.identity(runner.me), *HARDENED, "-v", f"{project}:{project}:Z", "-w", str(project),
             runner.image, "build", "--", "bash", "-c", script],
            check=True, stdout=subprocess.DEVNULL, timeout=60,
        )
        try:
            deadline = time.monotonic() + 30
            while not (project / "started").exists():
                require(time.monotonic() < deadline, "the command did not start")
                time.sleep(0.1)
            begin = time.monotonic()
            subprocess.run([runner.engine, *request, container], check=True, capture_output=True, timeout=60)
            try:
                subprocess.run([runner.engine, "wait", container], capture_output=True, timeout=20)
            except subprocess.TimeoutExpired:
                pass  # Reported below.
            seconds = time.monotonic() - begin
            state = subprocess.run([runner.engine, "inspect", "--format", "{{.State.ExitCode}}", container],
                                   check=True, capture_output=True, text=True, timeout=30).stdout.strip()
        finally:
            subprocess.run([runner.engine, "rm", "--force", container], capture_output=True, timeout=60)
        require(seconds < 8 and state == str(code), f"{name} took {seconds:.1f} s and ended with {state}")
        require((project / "handled").exists() == (code == 42) and not (project / "finished").exists(),
                "the command did not get the signal")


def check_refusals(runner):
    """Each wrong launch stops before the command, with one line that names the fix."""
    print("Checking refused launches", flush=True)
    me, other = runner.me, (runner.me[0] + 1, runner.me[1] + 1)
    project = runner.project("refused", me)
    mount = ["-v", f"{project}:{project}:Z", "-w", str(project)]
    touch = ["touch", str(project / "ran")]
    if runner.engine == "podman":
        wrong = [
            ("root of a mapped range", ["--userns=keep-id", "--user", "0:0", *mount], touch, "running as root"),
            ("the image's user", mount, touch, "--userns=keep-id"),
        ]
        run = runner.container(project, ["--user", "0:0"], "build", "--", "touch", "by-root")
        require_success(run, "uid 0 in rootless Podman")
        require_owner(project, me)
    else:
        wrong = [
            ("root", ["--user", "0:0", *mount], touch, "running as root"),
            ("hardened root", ["--user", "0:0", *HARDENED, *mount], touch, "running as root"),
            ("another user's project", [*runner.identity(other), *mount], touch, "cannot write to"),
        ]
    wrong += [
        ("read-only project", [*runner.identity(me), "-v", f"{project}:{project}:ro,Z", "-w", str(project)], touch,
         "without :ro"),
        ("no command", [*runner.identity(me), *mount], [], "no command given"),
        ("empty command", [*runner.identity(me), *mount], [""], "no command given"),
        ("image directory", runner.identity(me), ["true"], '-w "$PWD"'),
        ("image /tmp", [*runner.identity(me), "-w", "/tmp"], ["true"], '-w "$PWD"'),
    ]
    if runner.engine == "docker":  # Podman adds this /tmp by itself.
        wrong.append(("no /tmp", [*runner.identity(me), "--read-only", *mount], touch, "--tmpfs"))
    for name, flags, command, fix in wrong:
        run = runner.container(None, flags, "build", "--", *command)
        one_line = len(run.stderr.splitlines()) == 1 and not run.stdout
        require(run.returncode == STOPPED and fix in run.stderr and one_line,
                f"{name}: exit {run.returncode}, {run.stdout}{run.stderr}")
        require(not (project / "ran").exists(), f"{name}: the command ran")


def check_build_preset(runner):
    """A CMake preset called "build" still belongs to the preset runner."""
    print("Checking a preset called build", flush=True)
    project = runner.project("preset", runner.me, EXAMPLES / "native-ci")
    tree = {"generator": "Ninja", "binaryDir": "${sourceDir}/out"}
    (project / "CMakePresets.json").write_text(json.dumps({
        "version": 3, "configurePresets": [{"name": "build", **tree}],
        "buildPresets": [{"name": "build", "configurePreset": "build"}],
        "testPresets": [{"name": "build", "configurePreset": "build"}],
    }))
    for number, arguments in enumerate((["build"], ["build", "--expect-tests", "2"])):
        output = runner.project(f"preset-output-{number}", runner.me)
        run = runner.container(None, [*runner.identity(runner.me), *HARDENED, "-v", f"{project}:/workspace:ro,Z",
                                      "-v", f"{output}:/artifacts:Z", "-e", f"JOB_ID=preset-{number}"], *arguments)
        require_success(run, f"preset runner with {arguments}")
        report = job_files.report(output / "job-report.json")
        require(report["metadata"]["configure_preset"] == "build" and report["tests"]["passed"] == 2, "wrong report")
    run = runner.container(project, runner.identity(runner.me), "build", "true")
    require(run.returncode == 2 and "build -- ./build.sh" in run.stderr, f"missing --: {run.stderr}")


def check_user_names(runner):
    """An unknown ID has a name that SPT makes up, unless a read-only /etc/passwd has one."""
    if runner.engine == "podman":
        return  # Podman adds the entry itself.
    print("Checking user names", flush=True)
    project = runner.project("names", DEVELOPER)
    run = runner.build(project, DEVELOPER, "whoami", flags=HARDENED)
    require(run.stdout.strip() == f"uid{DEVELOPER[0]}", f"whoami says {run.stdout or run.stderr}")
    accounts = runner.container(None, ["--entrypoint", "cat"], "/etc/passwd").stdout
    passwd = runner.work / "passwd"
    passwd.write_text(accounts + "dev:x:{}:{}::/tmp/spt:/bin/bash\n".format(*DEVELOPER))
    passwd.chmod(0o644)
    run = runner.build(project, DEVELOPER, "bash", "-c", "whoami; echo $USER; echo x:x:0:0::/:/bin/sh >> /etc/passwd",
                       flags=[*HARDENED, "-v", f"{passwd}:/etc/passwd:ro"])
    require(run.stdout == "dev\ndev\n" and run.returncode != 0, f"mounted passwd: {run.stdout} {run.stderr}")


def check_project_image(runner):
    """Build the example project image and use it as a user that it does not know."""
    print("Checking the project image", flush=True)
    context = runner.project("context", runner.me, EXAMPLES / "native-project-image")
    made = runner.build(context, runner.me, "bash", "vendor/sample/make.sh", flags=HARDENED)
    require_success(made, "the prebuilt library")
    digest = made.stdout.split()[0]
    # Another user, directory and time must give the same file. BuildKit takes a file with the path, size and time of an
    # earlier one for the same file, so parallel runs with different files would receive each other's.
    again = runner.build(runner.project("context-again", DEVELOPER, EXAMPLES / "native-project-image"), DEVELOPER,
                         "bash", "vendor/sample/make.sh", flags=HARDENED)
    require(again.stdout == made.stdout, f"the prebuilt library differs between runs: {again.stdout}{again.stderr}")
    # A trial build of the library must not disturb the image build.
    trial = runner.build(context, runner.me, "bash", "-c", "cd library && cmake --preset gcc8", flags=HARDENED)
    require_success(trial, "a trial build of the library")
    tag = f"localhost/spt-native-project:{uuid.uuid4().hex[:12]}"
    extended = f"{tag}-extended"

    def image_build(checksum, *more):
        return subprocess.run(
            [runner.engine, "build", "--build-arg", f"NATIVE_IMAGE={runner.image}",
             "--build-arg", f"VENDOR_SHA256={checksum}", *more, str(context)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
            timeout=600,
        )

    try:
        refused = image_build("0" * 64, "--target", "parts")
        require(refused.returncode != 0 and "libvendorsum.a: FAILED" in refused.stdout,
                f"the image build did not stop at a wrong checksum\n{refused.stdout[-3000:]}")
        built = image_build(digest, "--tag", tag)
        require(built.returncode == 0, f"project image\n{built.stdout[-3000:]}")
        use_project_image(runner, tag)
        # A team adds its own packages. These two come from PowerTools and make fully static programs possible.
        recipe = context / "Dockerfile"
        own = recipe.read_text().replace(" git-core \\\n", " git-core glibc-static libstdc++-static \\\n")
        require("glibc-static" in own, "the package list has changed")
        recipe.write_text(own)
        built = image_build(digest, "--tag", extended)
        require(built.returncode == 0, f"project image with more packages\n{built.stdout[-3000:]}")
        static = "echo 'int main() { return 0; }' > static.cpp && g++ -static static.cpp -o static && ./static"
        run = runner.build(runner.project("static", DEVELOPER), DEVELOPER, "bash", "-c", static, image=extended)
        require_success(run, "a fully static program")
    finally:
        for name in (tag, extended):
            subprocess.run([runner.engine, "image", "rm", "--no-prune", name] if runner.engine == "docker"
                           else [runner.engine, "image", "rm", name], capture_output=True, timeout=120)


def use_project_image(runner, image):
    user = DEVELOPER
    default = subprocess.run([runner.engine, "image", "inspect", "--format", "{{.Config.User}}", image],
                             check=True, capture_output=True, text=True, timeout=30).stdout.strip()
    require(default == "1001:1001", f"the project image starts as {default}")
    project = runner.project("project image", user, EXAMPLES / "native-project-image/project")

    def build(*command, flags=HARDENED):
        return runner.build(project, user, *command, flags=flags, image=image)

    # The compiler of each object in each library variant, from the library itself.
    for variant, major in (("gcc8", "8"), ("gcc16", "16"), ("gcc16-asan", "16"), ("vendor", "8")):
        library = "vendorsum" if variant == "vendor" else "measure"
        comment = build("readelf", "-p", ".comment", f"/opt/project/{variant}/lib/lib{library}.a")
        versions = set(re.findall(r"GCC: \([^)]*\) (\d+)\.", comment.stdout))
        require(versions == {major}, f"{variant} library was built by {comment.stdout}")

    for preset, program, measure in (("gcc8", "8", "8"), ("gcc16", "16", "16"), ("gcc16-asan", "16", "16"),
                                     ("gcc16-gcc8-library", "16", "8")):
        # One preset through the Python task runner, the others through the project's script.
        command = ["invoke", "test", "--preset", preset] if preset == "gcc8" else ["bash", "build.sh", preset]
        run = build(*command)
        require_success(run, f"{preset} in the project image")
        tests = "2" if preset == "gcc16-asan" else "1"
        require(f"100% tests passed, 0 tests failed out of {tests}" in run.stdout, f"{preset} tests: {run.stdout}")
        versions = build(f"build/{preset}/demo").stdout
        require(re.findall(r"(?:program|measure|vendorsum) (\d+)\.", versions) == [program, measure, "8"],
                f"{preset}: {versions}")
        require_source_path(runner, project, user, f"build/{preset}/demo", "main.cpp", image=image)

    # The same over-read in a library without AddressSanitizer goes unreported. Valgrind finds it.
    control = ("cmake --preset gcc16-asan -B build/control "
               "'-DCMAKE_PREFIX_PATH=/opt/project/gcc16;/opt/project/vendor' "
               "&& cmake --build build/control && build/control/demo overread")
    require_success(build("bash", "-c", control), "AddressSanitizer program with a plain library")
    found = build("valgrind", "--error-exitcode=9", "build/gcc16/demo", "overread")
    require(found.returncode == 9 and "measure::total" in found.stderr, f"Valgrind: {found.stderr}")
    require_success(build("git", "--version"), "added package")
    require_success(build("invoke", "test", flags=()), "project image without the hardened flags")
    require_owner(project, runner.owner(user))

    # The preset runner still works here, and its evidence lists the added packages.
    example = runner.project("project image preset", runner.me, EXAMPLES / "native-ci")
    output = runner.project("project image output", runner.me)
    run = runner.container(None, [*runner.identity(runner.me), *HARDENED, "-v", f"{example}:/workspace:ro,Z",
                                  "-v", f"{output}:/artifacts:Z", "-e", "JOB_ID=project-image"], "debug", image=image)
    require_success(run, "preset runner in the project image")
    listed = (output / "results/native-ci/raw/native-rpms.txt").read_text().splitlines()
    installed = build("rpm", "-qa").stdout.splitlines()
    require(listed == sorted(installed) and any(name.startswith("git-core-") for name in listed),
            f"the package list is out of date: {set(listed) ^ set(installed)}")


FUZZ_BUILD = r"""
set -euo pipefail
[[ $(whoami) == "uid$(id -u)" && $(id -gn) == "gid$(id -g)" ]]
printf 'int half(int x) { return x > 7 ? x / 2 : x; }\n' > half.c
printf 'int half(int x);\nint main(int c, char **v) { return half(c); }\n' > main.c
gcc -c half.c && ar rc libhalf.a half.o
for path in /usr/bin /opt/rh/gcc-toolset-16/root/usr/bin; do
    version=$(PATH=$path:$PATH gcc -dumpversion)
    export PATH=$path:$PATH
    [[ $(afl-gcc-fast -dumpversion) == "$version" ]]
    afl-gcc-fast main.c libhalf.a -o "main-$version"
    spt-fuzz-package --target "main-$version" --output "package-$version"
    grep -q "gcc${version%%.*}" "package-$version/fuzz-package.json"
done
"""


def check_fuzz_build(runner, image=None):
    """afl-gcc-fast follows the gcc on PATH, warns about a library without coverage, and its programs can be packed."""
    print("Checking the fuzz build", flush=True)
    project = runner.project(f"fuzz-{uuid.uuid4().hex[:8]}", DEVELOPER)
    run = runner.build(project, DEVELOPER, "bash", "-c", FUZZ_BUILD, flags=HARDENED, image=image)
    require_success(run, "the fuzz build")
    require(run.stdout.count("instrumentation afl") == 2 and run.stderr.count("warning: libhalf.a") == 2
            and run.stderr.count("the fuzzer can see almost no code in the program") == 2,  # main() has no branch, and the rest is in the library
            f"fuzz build: {run.stdout}{run.stderr}")
    require_owner(project, runner.owner(DEVELOPER))


RECORD_BUILD = r"""
set -euo pipefail
printf '%s\n' 'int one(void) { return ONE; }' > one.c
printf '%s\n' 'extern "C" int one(void); int main() { return one() - 1; }' > main.cpp
printf '%s\n\t%s\n' 'app: one.o main.o' 'g++ -o $@ $^' 'one.o: one.c' \
    '/opt/rh/gcc-toolset-16/root/usr/bin/gcc -DONE=1 -c -o $@ $<' 'main.o: main.cpp' 'clang++ -c -o $@ $<' > Makefile
record-compile-commands make -j2
./app
clang-tidy --quiet -p . -checks='-*,clang-analyzer-*' one.c main.cpp
"""


def check_compile_database(runner):
    """A Make build has no compile database of its own. The recorded one must be good enough for clang-tidy."""
    print("Checking record-compile-commands", flush=True)
    project = runner.project("record", DEVELOPER)
    require_success(runner.build(project, DEVELOPER, "bash", "-c", RECORD_BUILD, flags=HARDENED), "the recorded build")
    rows = {row["file"]: row for row in json.loads((project / "compile_commands.json").read_bytes())}
    require(rows.keys() == {"one.c", "main.cpp"} and "-DONE=1" in rows["one.c"]["arguments"]
            and all(row["directory"] == str(project) for row in rows.values()), f"wrong compile database: {rows}")
    require_owner(project, runner.owner(DEVELOPER))


ANALYZE_BUILD = r"""
set -euo pipefail
mkdir src obj
# Two files of the same name, which compile only with their own flags.
printf '%s\n' 'int one(void) { return ONE; }' > util.c
printf '%s\n' 'int two(int a) {' '  if (a > 5)' '    return 1;' '  return TWO;' '}' > src/util.c
printf '%s\n' 'int one(void); int two(int); int main(void) { return one() + two(1) - 3; }' > main.c
printf '%s\n' 'int never(void) { return 1; }' > never.c
cat > run.sh <<'END'
set -e
$CC --coverage -DONE=1 -c util.c -o obj/one.o
$CC --coverage -DTWO=2 -c src/util.c -o obj/two.o
$CC --coverage -c main.c -o obj/main.o
$CC --coverage obj/*.o -o obj/app
obj/app
# Compiled for coverage, and in no program that runs. Many build scripts look for their files and tools like this.
find . -name 'never.c' -print0 | xargs -0 -I{} "$(which "$CC")" --coverage -c {} -o obj/never.o
END
record-compile-commands sh -e run.sh
"""


def check_make_project(runner):
    """A build by plain compiler commands, recorded and then checked by the two standalone jobs."""
    for name, compiler in (("gcc8", "/usr/bin/gcc"), ("gcc16", "/opt/rh/gcc-toolset-16/root/usr/bin/gcc")):
        print(f"Checking the jobs on a plain build with {name}", flush=True)
        project = runner.project(f"plain-{name}", DEVELOPER)
        mount = ("-v", f"{project}:/workspace:Z", "-w", "/workspace")
        done = runner.container(None, [*runner.identity(DEVELOPER), *HARDENED, *mount, "-e", f"CC={compiler}"],
                                "build", "--", "bash", "-c", ANALYZE_BUILD)
        require_success(done, "the plain build")
        reports = {}
        for job in ("analyze-source", "collect-coverage"):
            output = runner.project(f"plain-{name}-{job}", DEVELOPER)
            done = runner.container(None, [*runner.identity(DEVELOPER), *HARDENED, "-v", f"{project}:/workspace:ro,Z",
                                           "-v", f"{output}:/artifacts:Z", "-e", f"JOB_ID=plain-{job}"], job)
            require_success(done, f"{job} after the plain build")
            reports[job] = job_files.report(done.stdout.splitlines()[-1])
        require(reports["analyze-source"]["analysis"]["clang_tidy"] == "ran", "clang-tidy did not run")
        coverage = reports["collect-coverage"]["coverage"]
        done = runner.container(None, [*runner.identity(DEVELOPER), *HARDENED, "-v", f"{project}:/mnt:Z", "-w", "/mnt",
                                       "-e", f"CC={compiler}"], "build", "--", "bash", "-c",
                                "rm -r obj compile_commands.json; mkdir obj; record-compile-commands sh -e run.sh")
        require_success(done, "the plain build at another path")
        for job, reason in (("analyze-source", "names no file in /workspace"),
                            ("collect-coverage", "3 sources were not found")):
            results = runner.project(f"plain-{name}-moved-{job}", DEVELOPER)
            done = runner.container(None, [*runner.identity(DEVELOPER), *HARDENED, "-v", f"{project}:/workspace:ro,Z",
                                           "-v", f"{results}:/artifacts:Z", "-e", f"JOB_ID=moved-{job}"], job)
            report = job_files.report(done.stdout.splitlines()[-1])
            if job == "collect-coverage" and name == "gcc8":  # GCC 8.5 does not record where it ran.
                require(done.returncode == 0 and report["coverage"] == coverage, "a moved project has other coverage")
            else:
                require(done.returncode == 1 and reason in report["message"], f"{job} accepted other paths: {report}")
        require((coverage["files"], coverage["lines_missed"], coverage["sources_not_found"],
                 coverage["objects_never_run"]) == (3, 1, 0, 1),
                f"wrong coverage of the plain build: {coverage}")


PREPARE_REPOSITORY = r"""
set -euo pipefail
dnf -y -q install dnf-plugins-core createrepo_c rpm-sign
cd "$1"
shift
dnf -q --enablerepo=powertools download "$@"
index() {
    createrepo_c -q --excludes 'unsigned/*' .
    # clang and llvm come from a module. Without its metadata dnf refuses them, as it would from a mirror that lacks it.
    modifyrepo_c --mdtype=modules /var/cache/dnf/appstream-*/repodata/*-modules.yaml.* repodata
}
index
# The same repository again, with one package that has lost its signature.
mkdir unsigned
ln -- *.rpm unsigned/
cd unsigned
cp --remove-destination ../cppcheck-*.rpm .
rpm --delsign cppcheck-*.rpm
index
"""


def offline_build(runner, *arguments, network=False):
    """Build an image. Without network access dnf, pip and every other RUN step can reach only the build's inputs."""
    return subprocess.run(
        [runner.engine, "build", "--no-cache", *([] if network else ["--network=none"]), *arguments],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
        timeout=1200,
    )


def image_text(runner, image, path):
    shown = runner.container(None, ["--entrypoint", "cat"], path, image=image)
    require_success(shown, f"reading {path}")
    return shown.stdout


def require_no_leak(runner, image, secret, allowed):
    """Search every file of every layer, the history and the configuration for words from the site's files.
    `secret` must appear nowhere. Each of `allowed` maps a word to the only file that may contain it."""
    saved = runner.work / "saved.tar"
    subprocess.run([runner.engine, "save", "--output", str(saved), image], check=True, timeout=600)
    words = [secret.encode(), *(word.encode() for word in allowed)]
    found = []
    try:
        with tarfile.open(saved) as outer:
            for member in outer:
                if not member.isfile():
                    continue
                data = outer.extractfile(member)
                try:
                    with tarfile.open(fileobj=data, mode="r|*") as layer:
                        for item in layer:
                            if item.isfile():
                                content = layer.extractfile(item).read()
                                found += [(word, item.name) for word in words if word in content or word in
                                          item.name.encode()]
                except tarfile.ReadError:
                    data.seek(0)
                    content = data.read()
                    found += [(word, member.name) for word in words if word in content]
    finally:
        saved.unlink(missing_ok=True)
    wrong = [(word.decode(), name) for word, name in found
             if word == secret.encode() or allowed[word.decode()] != name.lstrip("./")]
    require(found and not wrong, f"{image} holds words from the site's files: {wrong}")
    listing = runner.container(None, ["--entrypoint", "ls"], "-A", "/run", image=image)
    require(listing.returncode == 0 and not {"site-repos", "site-dnf", "wheels", "aflpp-source"} & set(listing.stdout.split()),
            f"{image} keeps mount points in /run: {listing.stdout}")


def check_offline_rebuild(runner):
    """Rebuild the image and the example project image from a small local repository, without network access."""
    print("Preparing a local repository with the image's packages", flush=True)
    listed = image_text(runner, runner.image, "/opt/spt/native-rpms.txt").splitlines()
    base = image_text(runner, runner.image, "/opt/spt/native-base.txt").strip()
    # rpm lists the imported signing key as a package, which no repository holds. llvm is installed and removed.
    wanted = [name for name in listed if not name.startswith("gpg-pubkey-")]
    wanted += ["llvm-" + name.removeprefix("llvm-libs-") for name in listed if name.startswith("llvm-libs-")]
    token = uuid.uuid4().hex[:12]
    secret, folder = f"secret{token}", f"packages{token}"
    site = runner.work / "site-repos"
    packages = site / folder
    packages.mkdir(parents=True)
    root = ["--user", "0:0"]
    # The packages of the example project image and of the stage that builds AFL++'s compiler, with whatever they need
    # beyond the image.
    added = runner.container(packages, [*root, "--entrypoint", "dnf"], "-y", "-q", "--enablerepo=powertools",
                             "install", "--downloadonly", f"--downloaddir={packages}", "git-core",
                             "gcc-plugin-devel", "gcc-toolset-16-gcc-plugin-devel", "make")
    require_success(added, "downloading the additional packages")
    made = runner.container(packages, [*root, "--entrypoint", "bash"], "-c", PREPARE_REPOSITORY, "prepare",
                            str(packages), *wanted, image=base, timeout=1200)
    require_success(made, "preparing the local repository")
    runner.give_back()
    # gpgcheck=0 must be overridden. The user name, password, CA file and the unused repository must never be read
    # into an image. Only the local path may appear, in native-repos.txt. The CA file only lies beside the repository
    # files: no enabled repository uses TLS, so dnf never opens it. Its check shows that the directory is not copied.
    (site / "offline.repo").write_text(
        f"[offline]\nname=Local packages\nbaseurl=file:///run/site-repos/{folder}\ngpgcheck=0\n"
        "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial\n"
        f"username=user-{secret}\npassword={secret}\n\n"
        f"[unused]\nname=Unused\nbaseurl=https://user:{secret}@mirror.invalid/rocky/?token={secret}\n"
        "sslcacert=/run/site-repos/site-ca.pem\nenabled=0\n")
    (site / "site-ca.pem").write_text(f"{secret}\n")

    dockerfile = ROOT / "images/native-rocky8/Dockerfile"
    commit = re.search(r"^ARG AFLPP_COMMIT=(\w+)$", dockerfile.read_text(), re.MULTILINE)[1]
    source = runner.project("aflpp-source", runner.me)
    with urllib.request.urlopen(f"https://github.com/AFLplusplus/AFLplusplus/archive/{commit}.tar.gz", timeout=120) as page:
        (source / "aflpp.tar.gz").write_bytes(page.read())

    offline = f"localhost/spt-native-offline:{token}"
    project, local_base = f"{offline}-project", f"{offline}-base"
    context = runner.project("offline-context", runner.me, EXAMPLES / "native-project-image")
    recipe = ("--file", str(dockerfile), "--build-arg", f"COMPILERS_IMAGE={local_base}",
              "--build-context", f"aflpp-source={source}")
    try:
        # The base under another name, as a copy from a local registry would have.
        subprocess.run([runner.engine, "tag", base, local_base], check=True, timeout=60)
        print("Rebuilding the image without network access", flush=True)
        built = offline_build(runner, *recipe, "--build-context", f"site-repos={site}", "--tag", offline, str(ROOT))
        require(built.returncode == 0, f"offline image\n{built.stdout[-3000:]}")
        rebuilt = image_text(runner, offline, "/opt/spt/native-rpms.txt").splitlines()
        require(rebuilt == listed, f"the packages differ: {set(rebuilt) ^ set(listed)}")
        repos = image_text(runner, offline, "/opt/spt/native-repos.txt")
        require(repos == f"offline file:///run/site-repos/{folder}\n", f"native-repos.txt: {repos}")
        require(image_text(runner, offline, "/opt/spt/native-base.txt") == f"{local_base}\n", "native-base.txt")
        require_no_leak(runner, offline, secret, {folder: "opt/spt/native-repos.txt"})
        # The image's own AFL++ compilers work for a project that has no network either.
        check_fuzz_build(runner, offline)

        print("Building the example project image without network access", flush=True)
        made = runner.build(context, runner.me, "bash", "vendor/sample/make.sh", flags=HARDENED, image=offline)
        require_success(made, "the prebuilt library")
        wheels = runner.project("offline-wheels", runner.me)
        shutil.copyfile(context / "tools.txt", wheels / "tools.txt")
        fetch = ("python3.12 -m venv /tmp/pip && /tmp/pip/bin/pip download --quiet --only-binary=:all: "
                 "--require-hashes -r tools.txt -d . && rm tools.txt")
        fetched = runner.build(wheels, runner.me, "bash", "-c", fetch, image=offline)
        require_success(fetched, "downloading the wheels")
        options = ("--build-arg", f"NATIVE_IMAGE={offline}", "--build-arg", f"VENDOR_SHA256={made.stdout.split()[0]}",
                   "--build-context", f"site-repos={site}", "--build-context", f"wheels={wheels}")
        built = offline_build(runner, *options, "--tag", project, str(context))
        require(built.returncode == 0, f"offline project image\n{built.stdout[-3000:]}")
        listed = image_text(runner, project, "/opt/spt/native-rpms.txt").splitlines()
        installed = runner.container(None, ["--entrypoint", "rpm"], "-qa", image=project).stdout.splitlines()
        require(listed == sorted(installed) and any(name.startswith("git-core-") for name in listed),
                "the project image's package list is out of date")
        require_success(runner.container(None, ["--entrypoint", "invoke"], "--version", image=project), "invoke")
        require_no_leak(runner, project, secret, {folder: "opt/spt/native-repos.txt"})

        # With network access, a package that the local repository lacks must still fail: the public mirrors are off.
        print("Checking that a package missing from the local repository stops each build", flush=True)
        recipe_file = context / "Dockerfile"
        own = recipe_file.read_text().replace(" git-core \\\n", " git-core glibc-static \\\n")
        require("glibc-static" in own, "the package list has changed")
        recipe_file.write_text(own)
        failed = offline_build(runner, *options, str(context), network=True)
        require(failed.returncode != 0 and "Unable to find a match: glibc-static" in failed.stdout,
                f"the project image did not stop at a missing package\n{failed.stdout[-3000:]}")
        missing = runner.project("site-without-cppcheck", runner.me)
        shutil.copytree(packages, missing / folder, copy_function=os.link)
        (missing / "offline.repo").write_text((site / "offline.repo").read_text().replace(
            "gpgcheck=0\n", "gpgcheck=0\nexcludepkgs=cppcheck\n", 1))
        failed = offline_build(runner, *recipe, "--build-context", f"site-repos={missing}", str(ROOT), network=True)
        require(failed.returncode != 0 and "Unable to find a match: cppcheck" in failed.stdout,
                f"the image did not stop at a missing package\n{failed.stdout[-3000:]}")

        # The repository file says gpgcheck=0, and Rocky's key is already in the base. Only a package without a
        # signature shows that dnf looks.
        print("Checking that a package without a signature stops the build", flush=True)
        unsigned = runner.project("site-unsigned", runner.me)
        shutil.copytree(packages / "unsigned", unsigned / folder, copy_function=os.link)
        shutil.copyfile(site / "offline.repo", unsigned / "offline.repo")
        failed = offline_build(runner, *recipe, "--build-context", f"site-repos={unsigned}", str(ROOT))
        require(failed.returncode != 0 and re.search(r"Package cppcheck-\S+ is not signed", failed.stdout),
                f"the image took a package without a signature\n{failed.stdout[-3000:]}")
    finally:
        for name in (offline, project, local_base):
            subprocess.run([runner.engine, "image", "rm", *(["--no-prune"] if runner.engine == "docker" else []),
                            name], capture_output=True, timeout=120)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("podman", "docker"), required=True)
    parser.add_argument("--skip-project-image", action="store_true",
                        help="leave out the example project image, which needs Rocky packages and PyPI")
    parser.add_argument("--offline-rebuild", action="store_true",
                        help="instead, rebuild the image and the example project image from a local repository without "
                             "network access. Preparing that repository needs the Rocky repositories and PyPI")
    parser.add_argument("image", help="local image name")
    args = parser.parse_args()
    require(os.getuid() != 0, "use the receiving user")
    require(args.image and not args.image.startswith("-") and not any(c.isspace() for c in args.image),
            "expected a local image reference")
    with tempfile.TemporaryDirectory(prefix="native-build-") as temp:
        work = Path(temp).resolve()
        runner = Runner(args.engine, args.image, work)
        try:
            if args.offline_rebuild:
                check_offline_rebuild(runner)
                print("Offline rebuild passed.")
                return
            check_users(runner)
            check_command(runner)
            check_stop(runner)
            check_refusals(runner)
            check_build_preset(runner)
            check_user_names(runner)
            check_fuzz_build(runner)
            check_compile_database(runner)
            check_make_project(runner)
            if not args.skip_project_image:
                check_project_image(runner)
        finally:
            runner.give_back()
    print("Native build mode passed" + (", without the project image." if args.skip_project_image else "."))


if __name__ == "__main__":
    main()
