#!/bin/sh
# What the image does without a command: the version of Node, as before, and for a person or an agent what else there is.
runs='vite and vitest'
if [ -e /opt/spt-frontend/no-browsers.txt ]; then
    add='Add one of them to the project in this folder: npm install NAME
Browser tests run in the image spt-frontend-browser. This one has no browsers'
else
    runs='vite, vitest and playwright test'
    add='Packages are added in the image spt-frontend-node-toolchain: npm install NAME'
fi
cat >&2 <<END
SPT frontend image. $runs run as they are, also in a project without an install.
In the folder of a project: docker run --rm --init --user "\$(id -u):\$(id -g)" -e HOME=/tmp -v "\$PWD:\$PWD" -w "\$PWD" IMAGE COMMAND
What is in it, for a program: spt-frontend-version
List the packages that need no internet: spt-frontend-version --packages
$add
END
exec node --version
