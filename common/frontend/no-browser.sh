#!/bin/sh
# Stands where Playwright looks for a browser, in the image that has none. Playwright shows this in place of its advice to download one.
cat /opt/spt-frontend/no-browsers.txt >&2
exit 1
