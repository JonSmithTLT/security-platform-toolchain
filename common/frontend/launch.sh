#!/bin/sh
# Start vite, vitest or playwright: the project's own if it has one, else the one of the image.
name=${0##*/} dir=${PWD%/}
if [ "$name" = playwright ] && [ "$1" = test ]; then
    # Says which copy runs, and stops if it does not fit the browsers.
    program=$(node /opt/spt-frontend/programs/which-playwright.cjs) || exit 3
    exec "$program" "$@"
fi
while [ -n "$dir" ]; do
    [ -x "$dir/node_modules/.bin/$name" ] && exec "$dir/node_modules/.bin/$name" "$@"
    dir=${dir%/*}
done
exec "/node_modules/.spt/$name" "$@"
