"""One command of an image for each question. The short way to add a test for a new feature: a row in questions/commands.json."""

import job


def commands(kit):
    for row in kit.questions("commands"):
        # The inputs are at /in, and the command can write to /out.
        out = kit.work / row["id"]
        out.mkdir()
        done = job.run(kit.image(row["image"]), *row["command"], codes=None, mounts=[(kit.args.inputs, "/in:ro"), (out, "/out")],
                       options=["--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1g"])
        said = done["out"] + "".join(path.read_text(errors="replace") for path in sorted(out.rglob("*")) if path.is_file())
        found = [part for part in row["right"] if part in said]
        # What it prints can hold times and paths, so only what is known to be right is kept.
        kit.fact(row["id"], {"exit_code": done["code"], "found": found}, revision=row.get("revision", 1))
        kit.score(row["id"], [len(found), len(row["right"])])
        kit.measure(row["id"], done)


PARTS = {"commands": commands}
