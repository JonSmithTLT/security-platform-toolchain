#!/bin/sh
# Stands in place of each browser of the image, whose own files are in files/ beside it, and starts it. Where its libraries are
# missing, because somebody mounted or copied the browsers into another image, it says so. Playwright looks for missing libraries
# beside Firefox only, not in files/, so its own long list doesn't come first.
self=$(readlink -f "$0")
here=${self%/*}
program=$here/files/${self##*/}
needs=$program
if [ "${self##*/}" = firefox ]; then
    # Firefox needs a newer libstdc++ than Rocky's. Its own processes inherit this.
    export LD_LIBRARY_PATH="$here/spt-libs"
    program=$here/files/firefox-bin
    needs=$here/files/libxul.so
fi
if [ ! -e /usr/lib64/libnspr4.so ]; then
    missing=$(LD_LIBRARY_PATH="$here/spt-libs:$here/files${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" ldd "$needs" 2>/dev/null | sed -n 's/^[[:space:]]*\([^ ]*\) => not found$/\1/p' | sort -u | tr '\n' ' ')
    if [ -n "$missing" ]; then
        if [ -e /opt/spt-frontend/no-browsers.txt ]; then
            cat /opt/spt-frontend/no-browsers.txt
        else
            echo "SPT: this browser is from the image spt-frontend-browser, and its libraries are only there. Run the browser tests in that image."
        fi >&2
        echo "Missing here: $missing" >&2
        exit 1
    fi
fi
exec "$program" "$@"
