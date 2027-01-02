"""Archives that a scan can't read, inside one that it opens: `archives_inside.py FOLDER` writes them. The checks of the scans compare what is named."""

import io
import sys
import zipfile
from pathlib import Path


def packed(**files):
    made = io.BytesIO()
    with zipfile.ZipFile(made, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return made.getvalue()


if __name__ == "__main__":
    folder, good = Path(sys.argv[1]), packed(**{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Title: parts\nImplementation-Version: 1.2\n"})
    (folder / "disk.iso").write_bytes(bytes(40000))
    (folder / "tools.zip").write_bytes(packed(**{"lib/bad.jar": b"PK\3\4broken", "lib/good.jar": good, "tool.whl": good, "disk.iso": bytes(3000)}))
