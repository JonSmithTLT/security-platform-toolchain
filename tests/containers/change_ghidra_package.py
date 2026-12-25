"""Copy a Ghidra zip as a team could have packed it: with a version name of its own and one more plugin."""

import sys
from zipfile import ZIP_DEFLATED, ZipFile


def main(source, target):
    with ZipFile(source) as old, ZipFile(target, "w", ZIP_DEFLATED, compresslevel=1) as new:
        for entry in old.infolist():
            data = old.read(entry)
            if entry.filename.endswith("/Ghidra/application.properties"):
                lines = data.decode().splitlines()
                # Ghidra itself takes any text after a dash.
                data = "\n".join(line + "-our team (3)" if line.startswith("application.version=") else line for line in lines) + "\n"
            new.writestr(entry, data)
        plugin = old.namelist()[0].partition("/")[0] + "/Ghidra/Extensions/TeamTools/"
        new.writestr(plugin + "extension.properties", "name=TeamTools\ndescription=x\nversion=11.0.1\n")
        new.writestr(plugin + "Module.manifest", "")
        new.writestr(plugin + "ghidra_scripts/TeamTools.java", "// a script that nobody runs\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
