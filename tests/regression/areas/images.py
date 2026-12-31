"""What is in each image: commands, packages and size. A command that went away is a loss that no other question sees."""

import json

import job

IMAGES = ("tools-base", "native-rocky8", "qa-native", "qa-protocol", "scanners", "search", "ghidra-reader", "frontend-node-toolchain", "frontend-browser")

LOOK = r"""
rpm -qa --qf 'rpm %{NAME} %{VERSION}-%{RELEASE}\n' 2> /dev/null
IFS=:
for folder in $PATH; do
    [ -d "$folder" ] || continue
    for file in "$folder"/*; do [ -x "$file" ] && [ ! -d "$file" ] && echo "command ${file##*/}"; done
done
unset IFS
"$(command -v python3.12 || echo /usr/libexec/platform-python)" -E -s - <<'P'
import json, os, re
# Not with find: some images do not have it.
for folder, inside, files in os.walk("/"):
    inside[:] = [name for name in inside if os.path.join(folder, name) not in ("/proc", "/sys", "/dev")]
    for name in inside:
        found = re.match(r"(.+)-([^-]+)\.dist-info$", name)
        if found:
            print("python", re.sub(r"[-_.]+", "-", found[1]).lower(), found[2])
    package = re.search(r".*/node_modules/((?:@[^/]+/)?[^/@][^/]*)$", folder)
    if package and "package.json" in files:
        with open(os.path.join(folder, "package.json"), encoding="utf-8") as text:
            print("npm", package[1], json.load(text).get("version"))
P
"""


def images(kit):
    for name in IMAGES:
        about = json.loads(job.docker("image", "inspect", kit.image(name)).stdout or "[]")
        if not about:
            raise job.Failed(f"no image {kit.image(name)}")
        kit.measure(name, {}, size=about[0]["Size"])
        config = about[0]["Config"]
        said = set(job.run(kit.image(name), "-c", LOOK, user=False, options=["--user", "0", "--entrypoint", "sh"])["out"].splitlines())
        kit.fact(f"{name}/start", {key: config.get(key) for key in ("Entrypoint", "Cmd", "User", "WorkingDir", "Volumes", "ExposedPorts")})
        kit.lines(f"{name}/commands", {line for line in said if line.startswith("command ")})
        packages = [line.split(" ") for line in said if line.startswith(("rpm ", "python ", "npm "))]
        # The names apart from the versions: an update is no news, a package that went away is.
        kit.lines(f"{name}/packages", {f"{row[0]} {row[1]}" for row in packages})
        kit.lines(f"{name}/package-versions", {" ".join(row) for row in packages})


PARTS = {"images": images}
