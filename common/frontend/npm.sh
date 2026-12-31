#!/bin/sh
# npm, with two repairs for this image. In a folder without a package.json npm would install into the image's own tools in
# /node_modules. And without a network it says the same of a package that is here as of one that is not.
dir=${PWD%/}
while [ -n "$dir" ] && [ ! -e "$dir/package.json" ] && [ ! -d "$dir/node_modules" ]; do dir=${dir%/*}; done
case " $* " in *" --prefix"* | *" -g "* | *" --global "*) ;; *) [ -n "$dir" ] || set -- --prefix "$PWD" "$@" ;; esac
case " $* " in
    *" install "* | *" i "* | *" add "*)
        node /opt/spt-frontend/programs/npm-ask.cjs "$@"
        case $? in 0) ;; 10) set -- "$@" --offline ;; *) exit 1 ;; esac
        node /opt/spt-frontend/programs/npm-fill.cjs ;;
    *" view "* | *" info "* | *" show "* | *" uninstall "* | *" update "* | *" exec "*) node /opt/spt-frontend/programs/npm-fill.cjs ;;
esac
exec /usr/bin/npm "$@"
