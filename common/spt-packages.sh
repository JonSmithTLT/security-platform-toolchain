#!/bin/bash
# Install Rocky packages in a recipe, and write down what the image then has. Every image has this command.
#
#   RUN --mount=type=bind,from=site-repos,target=/run/site-repos --mount=type=tmpfs,target=/run/site-dnf \
#       spt-packages install NAME [--module NAME:STREAM] [--enablerepo=REPOSITORY] PACKAGE...
#   spt-packages list NAME
#
# install first upgrades what is there, so an image gets the fixes of the day it is built, also on an older base. It
# writes /opt/spt/NAME-rpms.txt, every installed package, and /opt/spt/NAME-repos.txt, the repositories that dnf used.
# list writes only the packages again, for a recipe that adds or removes some afterwards.
#
# With repository files in /run/site-repos, dnf reads only those, keeps its cache and logs in memory, and checks every
# signature. An error in listing them stops the build: it must not fall back to the public mirrors.
set -euo pipefail

list_packages() {
    mkdir -p /opt/spt
    rpm -qa | LC_ALL=C sort > "/opt/spt/$1-rpms.txt"
    chmod 0755 /opt/spt
    chmod 0644 "/opt/spt/$1-rpms.txt"
}

# The id and URL of each repository, without user names, passwords, queries or fragments. The URL paths stay.
list_repositories() {
    dnf -q "$@" repolist --enabled -v | awk '
        $1 == "Repo-id" { id = $3 }
        $1 ~ /^Repo-(metalink|mirrors|baseurl)$/ && !(id in url) { url[id] = $3 }
        END {
            for (id in url) {
                u = url[id]
                sub(/,$/, "", u)
                sub(/[?#].*/, "", u)
                i = index(u, "://")
                if (i) {
                    rest = substr(u, i + 3)
                    sub(/^[^\/]*@/, "", rest)
                    u = substr(u, 1, i + 2) rest
                }
                print id, u
            }
        }' | LC_ALL=C sort
}

usage() {
    echo "Usage: spt-packages install NAME [--module NAME:STREAM] [--enablerepo=REPOSITORY] PACKAGE..., or list NAME" >&2
    exit 2
}

action=${1:-} name=${2:-}
[[ $name =~ ^[a-z][a-z0-9-]*$ ]] || usage
shift 2
case $action in
    list) [[ $# == 0 ]] || usage; list_packages "$name"; exit ;;
    install) ;;
    *) usage ;;
esac

# By default dnf stays with a mirror that sends 1 kB a second. With these two it takes the next one after 15 seconds
# below 20 kB a second. A higher limit would fail for people with a slow line, because it counts for each file.
module='' options=(--setopt=minrate=20k --setopt=timeout=15)
while [[ ${1:-} == --* ]]; do
    case $1 in
        --module) module=${2:?--module needs a value}; shift 2 ;;
        --enablerepo=?*) options+=("$1"); shift ;;
        *) usage ;;
    esac
done
(( $# )) || usage

found=''
# A recipe of your own can leave the mount out.
if [[ -e /run/site-repos ]]; then found=$(ls -A /run/site-repos); fi
if [[ $found ]]; then
    ls /run/site-repos/*.repo > /dev/null
    # A site can have one slow server and no other, so dnf's own limits stay.
    options=(--setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1'
        --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log)
fi

dnf -y "${options[@]}" --setopt=install_weak_deps=False upgrade
if [[ $module ]]; then dnf -y "${options[@]}" module enable "$module"; fi
dnf -y "${options[@]}" --setopt=install_weak_deps=False install "$@"
mkdir -p /opt/spt
list_repositories "${options[@]}" > "/opt/spt/$name-repos.txt"
test -s "/opt/spt/$name-repos.txt"
chmod 0644 "/opt/spt/$name-repos.txt"
dnf clean all
list_packages "$name"
