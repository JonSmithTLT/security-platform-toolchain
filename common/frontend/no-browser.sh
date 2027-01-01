#!/bin/sh
# Stands where Playwright looks for a browser, in a build without browsers. Playwright shows this in place of its advice to download one.
if [ -e /usr/lib64/libnspr4.so ]; then
    echo "SPT: Playwright looks for its browsers in $PLAYWRIGHT_BROWSERS_PATH, and none are there. Set PLAYWRIGHT_BROWSERS_PATH to the folder with yours." >&2
else
    cat /opt/spt-frontend/no-browsers.txt >&2
fi
exit 1
