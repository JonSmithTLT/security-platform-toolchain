#!/usr/bin/env bash
# Starts the workplace. Everything is made in here, as root, before the user signs in.
#
#   HOME_ON=share   the home folder lets nobody in but its user, not even root, as NFS does with root_squash. Here it is a FUSE
#                   mount, because a container has no NFS of its own. HOME_ON=nfs is the real thing, for the virtual machine.
#                   HOME_ON=disk is an ordinary folder.
#   OFFICE=ADDRESS  the server with the company's names and packages
set -euo pipefail
user=mira
echo "nameserver ${OFFICE:?}" > /etc/resolv.conf

# A user from a company directory has a number far above 65535, and a group with a space in its name.
echo 'domain users:x:1850000513:' >> /etc/group
useradd --no-create-home --home-dir /home/$user --uid 1850012345 --gid 1850000513 --groups docker $user
mkdir -p /home/$user /disk/homes /disk/work
chown $user: /disk/work
[[ -d /disk/homes/$user ]] || cp -r /etc/skel /disk/homes/$user
chown -R $user: /disk/homes/$user/.[a-z]* && chown $user: /disk/homes/$user && chmod 700 /disk/homes/$user
if [[ ${HOME_ON:=share} == share ]]; then
    chown $user: /home/$user && chmod 666 /dev/fuse
    # Not in /disk/homes, or Docker could reach the same files there.
    chmod 711 /disk/homes
    runuser -u $user -- bindfs --no-allow-other /disk/homes/$user /home/$user
elif [[ $HOME_ON == nfs ]]; then
    chmod 711 /disk/homes
    echo "/disk/homes 127.0.0.1(rw,sync,root_squash,no_subtree_check,insecure)" > /etc/exports
    systemctl start nfs-server
    mount -t nfs4 "127.0.0.1:/disk/homes/$user" /home/$user
else
    mount --bind /disk/homes/$user /home/$user
fi
as_user() { runuser -u $user -- env -C /home/$user HOME=/home/$user bash -euo pipefail -c "$1"; }

# Large checkouts are on the machine's own disk, as people do whose home folder is slow. A small one is in the home folder.
if [[ ! -e /disk/facts.json ]]; then
    as_user "python3.12 /lived-in/make_workplace.py /disk/work/made ${SMALL:+--small}
        mv /disk/work/made/code /disk/work/made/origins /disk/work/
        git -C /disk/work/code/tidewatch worktree repair /disk/work/code/tidewatch-frame-length
        for one in tidewatch pebble; do git -C /disk/work/code/\$one remote set-url origin /disk/work/origins/\$one.git; done
        mkdir ~/code && git clone -q /disk/work/origins/pebble.git ~/code/pebble"
    # Builds that once ran as root left these behind.
    for name in build-old build-nightly packaging/stage docs/generated tests/output third_party/cache; do
        mkdir -p "/disk/work/code/tidewatch/$name/cache"
        echo old > "/disk/work/code/tidewatch/$name/cache/state"
        chmod -R go-rwx "/disk/work/code/tidewatch/$name"
    done
    mv /disk/work/made/facts.json /disk/facts.json && rmdir /disk/work/made
fi
# What a browser saved, and the source of the same release beside it, unpacked.
if [[ -d /media/release ]]; then as_user 'mkdir -p ~/Downloads && ln -sf /media/release/* ~/Downloads/ && rm -rf ~/Downloads/source && cp -r /media/source ~/Downloads/source'; fi

if [[ ! -d /run/systemd/system && -f /sys/fs/cgroup/cgroup.controllers ]]; then
    # With cgroup v2, a group that holds processes cannot give its limits to containers.
    mkdir -p /sys/fs/cgroup/init
    for process in $(cat /sys/fs/cgroup/cgroup.procs); do echo "$process" > /sys/fs/cgroup/init/cgroup.procs || true; done
    sed 's/ / +/g; s/^/+/' /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control
fi
# /tmp has a few megabytes left, and runs no programs.
mount -t tmpfs -o size=256m,mode=1777,noexec tmpfs /tmp
head -c 250M /dev/zero > /tmp/somebody-elses-core-dump
if [[ -d /run/systemd/system ]]; then
    systemctl start docker
    exit
fi
rm -rf /var/run/docker.pid /var/run/docker /run/containerd
touch /run/made
exec dockerd > /var/log/dockerd.log 2>&1
