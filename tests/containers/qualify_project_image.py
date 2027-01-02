"""Take changed libraries out of another image with `spt project-image`, and build a program with them.

The other image is made here, and nothing else has its libraries. So what the program prints shows that it was built
with them. Run it as an ordinary user. Usage: python3.12 qualify_project_image.py NATIVE_IMAGE [--no-network]
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]
TEAM = r"""
FROM {image}
USER 0:0
RUN mkdir -p /opt/acme/lib /opt/acme/include /opt/other /opt/broken && cd /tmp \
    && echo 'int acme_level(void);' > /opt/acme/include/acme.h \
    && echo 'int acme_level(void) {{ return 7; }}' > a.c && gcc -c a.c && ar rc /opt/acme/lib/libacme.a a.o \
    && echo 'int acme_shared(void) {{ return 70; }}' > s.c && gcc -shared -fPIC -Wl,-soname,libacmes.so.1 -o /opt/acme/lib/libacmes.so.1 s.c \
    && ln -s libacmes.so.1 /opt/acme/lib/libacmes.so \
    && echo 'int far(void) {{ return 1; }}' > f.c && gcc -shared -fPIC -Wl,-soname,libfar.so.1 -o /opt/other/libfar.so.1 f.c \
    && echo 'int far(void); int near(void) {{ return far(); }}' > n.c && gcc -shared -fPIC -o /opt/broken/libnear.so n.c /opt/other/libfar.so.1 \
    && gcc -c -flto a.c && ar rc /opt/broken/liblto.a a.o && ln -s /nowhere/x.so /opt/broken/libgone.so
ENV ACME_ROOT=/opt/acme
"""
REPOSITORY = """\
[{name}]
name={name}
baseurl=https://someone:spt-hidden-word@dl.rockylinux.org/pub/rocky/8/{name}/x86_64/os/
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial
"""
PROGRAM = r"""
echo '#include <acme.h>
#include <stdio.h>
int acme_shared(void);
int main(void) { printf("%d %d\n", acme_level(), acme_shared()); }' > main.c
gcc -I"$ACME_ROOT/include" main.c "$ACME_ROOT/lib/libacme.a" -L"$ACME_ROOT/lib" -lacmes -Wl,-rpath,"$ACME_ROOT/lib" -o main && ./main
"""


def require(condition, message):
    if not condition:
        raise SystemExit(f"FAILED: {message}")


def spt(folder, *words):
    return subprocess.run([sys.executable, "-I", "-B", ROOT / "scripts/spt", "project-image", *words], cwd=folder, text=True, capture_output=True,
                          timeout=600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--no-network", action="store_true", help="leave out the check that installs a package")
    args = parser.parse_args()
    mark = uuid.uuid4().hex[:8]
    team, made, child = (f"spt-check-{name}-{mark}:1" for name in ("team", "made", "child"))
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        try:
            subprocess.run(["docker", "build", "-q", "-t", team, "-"], input=TEAM.format(image=args.image), text=True, check=True, timeout=300)

            print("Looking at the project's image", flush=True)
            looked = spt(folder, "--base", args.image, "--compare", team)
            require(looked.returncode == 0, looked.stderr)
            for line in ("/opt/acme  1 .a, 2 .so, 1 .h", "ACME_ROOT=/opt/acme", f"--copy {team}:/opt/acme", "--env ACME_ROOT=/opt/acme"):
                require(line in looked.stdout, f"--compare does not say {line!r}:\n{looked.stdout}")
            require("SPT's image lacks\n  none" in looked.stdout, f"--compare names packages that both have:\n{looked.stdout}")
            require(not any(folder.iterdir()), "--compare wrote a file")

            print("Building with the libraries of that image", flush=True)
            done = spt(folder, "--base", args.image, "--copy", f"{team}:/opt/acme", "--env", "ACME_ROOT=/opt/acme", "--tag", made)
            require(done.returncode == 0 and "Look at this" not in done.stdout, done.stdout + done.stderr)
            require("1 .a and 1 .so" in done.stdout, done.stdout)
            project = folder / "project"
            project.mkdir()
            ran = subprocess.run(["docker", "run", "--rm", "--init", "--network=none", "--user", f"{os.getuid()}:{os.getgid()}", "-v",
                                  f"{project}:{project}", "-w", project, made, "build", "--", "bash", "-c", PROGRAM], text=True, capture_output=True,
                                 timeout=120)
            require(ran.stdout == "7 70\n", f"the program was not built with the libraries of the project: {ran}")

            print("Making it again from the file", flush=True)
            before = (folder / "spt-image.toml").read_text()
            (folder / "spt-image.toml").write_text(before + "# a note\n")
            again = spt(folder, "--json")
            require(again.returncode == 0 and (folder / "spt-image.toml").read_text() == before + "# a note\n",
                    "the file does not make the image again, or lost a note")
            told = json.loads(again.stdout)
            require((told["status"], told["data"]["image"], told["data"]["problems"]) == ("ok", made, [])
                    and told["data"]["choices"] == str(folder.resolve() / "spt-image.toml"), f"wrong answer: {told}")
            subprocess.run(["docker", "build", "-q", "-t", child, "-"], input=f"FROM {made}\n", text=True, check=True, timeout=60)
            require(spt(folder, "--tag", child).returncode == 1, "an image built from the new one was replaced")
            taken = spt(folder, "--tag", team)
            require(taken.returncode == 1 and "would lose its name" in taken.stderr, f"the project's own image was replaced: {taken}")

            print("Naming what is wrong", flush=True)
            broken = spt(folder, "--copy", f"{team}:/opt/broken")
            for line in ("libnear.so needs libfar.so.1", "libgone.so is a link to /nowhere/x.so", "liblto.a was made with -flto by GCC"):
                require(line in broken.stdout, f"nothing says {line!r}:\n{broken.stdout}{broken.stderr}")
            before = (folder / "spt-image.toml").read_text()
            missing = spt(folder, "--copy", f"{team}:/opt/nothing")
            require(missing.returncode == 1 and "the image has no /opt/nothing" in missing.stderr, missing.stderr)

            if not args.no_network:
                print("Installing packages", flush=True)
                refused = spt(folder, "--dnf", "unzip", "spt-no-such-one", "spt-nor-this-one")
                require(refused.returncode == 1 and "these packages: spt-no-such-one, spt-nor-this-one" in refused.stderr, refused.stderr)
                require((folder / "spt-image.toml").read_text() == before, "a failed build changed the file")
                for number in (1, 2):  # Two files of one name, each with a login that must not stay anywhere.
                    (folder / f"{number}").mkdir()
                    (folder / f"{number}/site.repo").write_text(REPOSITORY.format(name=("BaseOS", "AppStream")[number - 1]))
                added = spt(folder, "--dnf", "unzip", "--repo", "1/site.repo", "--repo", "2/site.repo")
                require(added.returncode == 0, added.stderr)
                listed = subprocess.run(["docker", "run", "--rm", "--entrypoint", "grep", made, "-c", "^unzip-", "/opt/spt/native-rpms.txt"],
                                        text=True, capture_output=True, timeout=60)
                history = subprocess.run(["docker", "history", "--no-trunc", made], text=True, capture_output=True, timeout=60).stdout
                searched = subprocess.run(["docker", "run", "--rm", "--network=none", "--user", "0:0", "--entrypoint", "grep", made, "-rlF",
                                           "spt-hidden-word", "/etc", "/run", "/tmp", "/var", "/opt/spt"], text=True, capture_output=True, timeout=120)
                require("install.sh" in history and "spt-hidden-word" not in history + added.stdout + refused.stderr
                        and searched.returncode == 1 and not searched.stdout, f"the password stayed: {searched}")
                require(listed.stdout == "1\n", "the package list of the image lacks the new package")
        finally:
            subprocess.run(["docker", "image", "rm", "-f", child, made, team], capture_output=True, timeout=120)
    print("spt project-image passed")


if __name__ == "__main__":
    main()
