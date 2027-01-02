#!/usr/bin/env -S python3.12 -I -B
"""Show SPT's images on this machine, or give them the name of your own registry too: `spt images --name NAME`.

The images keep SPT's own name, which every guide and command uses. Nothing is copied or sent anywhere.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "commands")]
import answer  # noqa: E402
import spt_version  # noqa: E402
from spt_version import REGISTRY, Problem, say  # noqa: E402

FORM = "spt.images/1"
EXAMPLE = "registry.example.com/security"


def drop(known):
    """Take away the second names that SPT gave. An image that has no other name keeps it."""
    ours = {number for tags in spt_version.images().values() for number in tags.values()}
    theirs = spt_version.images(known["name"])
    spt_version.settle(known, theirs)
    for name, tags in theirs.items():
        for tag, number in tags.items():
            if known["given"].get(f"{name}:{tag}") == number and number in ours:
                spt_version.run("docker", "image", "rm", f"{known['name']}/spt-{name}:{tag}")


def rename(name):
    """Make this the second name, or have none."""
    # Docker leaves this part out of the names that it lists.
    name = re.sub(r"^(index\.)?docker\.io/(?=.)", "", name)
    if name != "none" and (not spt_version.SECOND_NAME.fullmatch(name) or len(name) > 200):
        raise Problem(f"{name} can't be the beginning of an image name. Give it in small letters and without a tag or a / at the end, "
                      f"such as {EXAMPLE}.")
    if f"{name}/".startswith(f"{REGISTRY}/"):
        raise Problem("This is SPT's own name, which the images always have.")
    if name in ("docker.io", "index.docker.io", "library"):
        raise Problem(f"{name} needs the name of your account or group on Docker Hub, such as docker.io/my-group.")
    with spt_version.names_locked():
        known = spt_version.second_name()
        if known["name"] != name:
            if known["name"]:
                servers = spt_version.settings() or {}
                if any(value.startswith(f"{known['name']}/spt-") for value in servers.values()):
                    raise Problem(f"The always-running servers are set to {known['name']}. Run your mcp-servers/setup.py command again "
                                  "with SPT's own names in --image and --ghidra-image, then repeat this. Nothing was changed.")
                drop(known)
            known = {"given": {}}
        # Asked for by name, an image whose SPT name was removed gets it back.
        ours = {number for tags in spt_version.images().values() for number in tags.values()}
        known["given"] = {key: number for key, number in known["given"].items() if number in ours}
        spt_version.save_second(known | {"name": None if name == "none" else name})


def elsewhere(second):
    """Other names under which images of SPT seem to be here."""
    found = set()
    for repository, _, _ in spt_version.all_images():
        prefix, slash, name = repository.rpartition("/spt-")
        if slash and name in spt_version.NAMES and prefix not in (REGISTRY, second):
            found.add(prefix)
    return sorted(found)


def show(second):
    found = spt_version.images()
    if found:
        say(f"SPT's images here are named {REGISTRY}/spt-NAME:TAG", "1")
        if second:
            say(f"and also {second}/spt-NAME:TAG", "1")
        say()
        for name, tags in sorted(found.items()):
            say(f"  {name:<24} {', '.join(sorted(tags))}")
    else:
        say(f"No image here is named {REGISTRY}/spt-NAME. Run bash spt-pack.sh init in the folder of an SPT pack, "
            f"or {ROOT}/scripts/spt init to build them.")
    for prefix in elsewhere(second):
        say(f"\nThere are also images named {prefix}/spt-NAME. If they are SPT's, this lets SPT's commands use them:\n"
            f"    {ROOT}/scripts/spt images --name {prefix}")
    if found and not second:
        say(f"\nTo find them under the name of your own registry too: {ROOT}/scripts/spt images --name {EXAMPLE}")


def main(argv=None):
    parser = answer.parser(argv, prog="spt images", description="Show SPT's images on this machine, or give them the name of your own registry too. They keep SPT's own name, which every guide and command uses, and nothing is copied or sent anywhere.", allow_abbrev=False, guide="docs/tasks/image-names.md",
                           calls=[("spt images", "Show the images that are here"), (f"spt images --name {EXAMPLE}", "Give them this name too")],
                           then="spt says which jobs these images can do.")
    parser.add_argument("--name", metavar="NAME", help=f"what comes before /spt-NAME, such as {EXAMPLE}, or none to have only SPT's own name")
    parser.add_argument("--json", action="store_true", help="answer for a program, on standard output")
    args = parser.parse_args(argv)
    try:
        if spt_version.attempt("docker", "info") is None:
            raise Problem("Docker does not answer. Start it, or ask for access to it.")
        if args.name:
            rename(args.name)
        differ = spt_version.follow()[1]
        second = spt_version.second_name()["name"]
        if args.json:
            print(json.dumps(answer.found(FORM, {
                "names": [name for name in (REGISTRY, second) if name], "other_names": elsewhere(second), "different": [list(pair) for pair in differ],
                "images": {name: sorted(tags) for name, tags in sorted(spt_version.images().items())}})))
            return 1 if differ else 0
        show(second)
        for own, second in differ:
            say(f"\nThese are two different images:\n    {own}\n    {second}\nSPT's commands use the first. To have the other one for both names:\n"
                f"    docker tag {second} {own}\nTo have the first one for both:\n    docker tag {own} {second}", "33")
        return 1 if differ else 0
    except KeyboardInterrupt:
        print(json.dumps(answer.failed(FORM, "STOPPED", "Stopped. Run it again to finish.", retry=answer.SAME))) if args.json else print("\nStopped. Run it again to finish.", file=sys.stderr)
        return 130
    except spt_version.FAILURES as exc:
        print(json.dumps(answer.failed(FORM, "NOT_POSSIBLE", str(exc)))) if args.json else print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
