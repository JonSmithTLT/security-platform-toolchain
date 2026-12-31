#!/bin/sh
# npm, with two repairs for this image. In a folder without a package.json npm would install into the image's own tools in
# /node_modules. And without a network it says the same of a package that is here as of one that is not.
dir=${PWD%/}
while [ -n "$dir" ] && [ ! -e "$dir/package.json" ] && [ ! -d "$dir/node_modules" ]; do dir=${dir%/*}; done
case " $* " in *" --prefix"* | *" -g "* | *" --global "*) ;; *) [ -n "$dir" ] || set -- --prefix "$PWD" "$@" ;; esac
# npm writes into its cache even when it only reads from it, and the image's belongs to root. So these commands get a copy
# in /tmp, once in each container. It is small: the packages in it are links.
own_cache() {
    from=$SPT_FRONTEND_NPM_CACHE/_cacache to=${TMPDIR:-/tmp}/spt-npm-cache-$(id -u)
    { [ "$npm_config_cache" = "$SPT_FRONTEND_NPM_CACHE" ] && [ ! -w "$from/index-v5" ]; } || return 0
    if [ ! -d "$to" ]; then
        mkdir -p "$to.$$/_cacache" && cp -rs "$from/content-v2" "$to.$$/_cacache/" && cp -r "$from/index-v5" "$to.$$/_cacache/" \
            && mv -T "$to.$$" "$to" 2>/dev/null || rm -rf "$to.$$"
    fi
    if [ -d "$to" ]; then
        export npm_config_cache="$to"
    else
        echo "SPT: npm can't write into ${TMPDIR:-/tmp}, so it can't install a package by its name here. With --read-only, start the container with --tmpfs /tmp too." >&2
    fi
}
case " $* " in
    *" install "* | *" i "* | *" add "* | *" view "* | *" info "* | *" show "* | *" uninstall "* | *" update "* | *" exec "*)
        own_cache
        node /opt/spt-frontend/programs/npm-ask.cjs "$@"
        case $? in
            0) ;;
            10) node /opt/spt-frontend/programs/npm-fill.cjs; export npm_config_offline=true ;;
            *) exit 1 ;;
        esac ;;
esac
exec /usr/bin/npm "$@"
