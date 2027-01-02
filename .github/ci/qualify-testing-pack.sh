#!/usr/bin/env bash
# Install an SPT pack on a clean Rocky Linux 8 machine without a network, as its guide says.
# Usage: qualify-testing-pack.sh FOLDER [DATA]. FOLDER is a pack, or the files of a release page. One without
# vulnerability data needs DATA, the folder that the two fetch commands wrote.
# The machine is a privileged container with no Docker, no Python 3.12 and only a loopback interface.
set -euo pipefail

if [[ ${1:-} != inside ]]; then
    pack=$(cd "${1:?Give the pack folder}" && pwd)
    data=()
    if [[ ${2:-} ]]; then data=(-v "$(cd "$2" && pwd):/media/data:ro"); fi
    if [[ ! -d $pack/data && ! ( -d ${2:-}/grype-db && -d ${2:-}/osv ) ]]; then
        echo "This pack has no vulnerability data. Give the folder with grype-db and osv after it." >&2
        exit 1
    fi
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
    rocky=$(sed -n 's/^FROM \(docker\.io\S*\) AS updated$/\1/p' "$here/../../images/tools-base/Dockerfile")
    store=$(docker volume create)
    home=$(docker volume create)
    source=$(mktemp)
    trap 'docker volume rm "$store" "$home" > /dev/null; rm -f "$source"' EXIT
    # What the release page offers as the source: the files of this commit, without their history.
    git -C "$here/../.." archive --prefix=source/ HEAD > "$source"
    chmod 644 "$source"
    docker run --rm --privileged --network=none --ulimit core=-1 -v "$pack:/media/whole:ro" -v "$here:/ci:ro" "${data[@]}" \
        -v "$source:/media/source.tar:ro" \
        -v "$store:/var/lib/docker" -v "$home:/home" "$rocky" bash /ci/qualify-testing-pack.sh inside
    exit
fi

step() { printf '\n==> %s (%s s)\n' "$*" "$SECONDS"; }
pack=/media/pack
as_user() { runuser -u tester -- env -C /home/tester HOME=/home/tester bash -euo pipefail -c "$1"; }

step "The machine is bare"
[[ $(echo /sys/class/net/*) == /sys/class/net/lo ]] || { echo "There is a network." >&2; exit 1; }
for tool in docker git jq python3.12; do if command -v "$tool"; then exit 1; fi; done
useradd --create-home --uid 1234 tester
# This one uses only the guided setup.
useradd --create-home --uid 1235 newcomer
as_newcomer() { runuser -u newcomer -- env -C /home/newcomer HOME=/home/newcomer bash -euo pipefail -c "$1"; }

if [[ -f /media/whole/RELEASE-NOTES.md ]]; then
    step "Check and unpack the downloaded files, with the commands of the release page"
    mkdir /home/downloads
    ln -s /media/whole/* /home/downloads/
    chown newcomer /home/downloads
    # The first block of commands. The notes link to the guide for the setup.
    sed -n '/^ *```bash$/,/^ *```$/{/```$/q;/```/!p}' /media/whole/RELEASE-NOTES.md | tee /home/unpack.sh
    [[ -s /home/unpack.sh ]]
    runuser -u newcomer -- env -C /home/downloads bash -euo pipefail -c '. /home/unpack.sh; pwd > ~newcomer/unpacked'
    ln -s "$(< /home/newcomer/unpacked)" "$pack"
else
    # The vulnerability data can stay behind and come later. So the machine first gets a pack without it.
    mkdir "$pack"
    for item in /media/whole/*; do [[ $item == */data ]] || ln -s "$item" "$pack/"; done
fi

step "The guided setup says what is missing"
if said=$(as_newcomer "bash $pack/spt-pack.sh init --for build" 2>&1); then exit 1; fi
grep -F 'Missing on this machine: docker git python3.12' <<< "$said"
grep -F "bash $pack/spt-pack.sh host" <<< "$said"

step "Check"
said=$(as_user "bash $pack/spt-pack.sh check")
echo "$said"
if [[ -e /media/whole/data ]]; then grep -F 'not here data/vulnerability-data' <<< "$said"; fi

step "Each image has a package list and a list of known vulnerabilities"
while read -r name _; do
    gzip -cd "$pack/reports/$name.packages.json.gz" | grep -c '"purl"' > /dev/null
    # Critical, high and lower in the table must add up to the rows of the list.
    counted=$(awk -F' *[|] *' -v name="$name" '$2 == name { print $4 + $5 + $6 }' "$pack/reports/README.md")
    [[ $counted -gt 0 && $(wc -l < "$pack/reports/$name.vulnerabilities.tsv") == $((counted + 1)) ]]
done < "$pack/images.tsv"
gzip -cd "$pack/reports/native-rocky8.packages.json.gz" | grep -F 'pkg:rpm/rocky/gcc@8.5.0' > /dev/null
# The pinned Gitleaks has this library built in, and this vulnerability of it has a fix. A newer Gitleaks can change that.
grep -P 'GHSA-f5wc-c3c7-36mc\tgolang\.org/x/crypto\tv0\.35\.0\t0\.52\.0$' "$pack/reports/scanners.vulnerabilities.tsv"
cat "$pack/reports/README.md"

step "Install Docker, Python 3.12, Git and jq"
bash "$pack/spt-pack.sh" host
usermod -aG docker tester
usermod -aG docker newcomer
# With cgroup v2, a group that holds processes cannot give its limits to containers. systemd arranges that on a real
# machine. Here, move the processes to a group of their own first, as Docker's own docker:dind image does.
if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
    mkdir /sys/fs/cgroup/init
    mapfile -t running < /sys/fs/cgroup/cgroup.procs
    # One that has ended since cannot be moved.
    for process in "${running[@]}"; do echo "$process" > /sys/fs/cgroup/init/cgroup.procs || true; done
    sed 's/ / +/g; s/^/+/' /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control
fi
# A container has no systemd. Docker's data must not be on the container's own overlay.
dockerd > /var/log/dockerd.log 2>&1 &
for _ in $(seq 60); do if docker info > /dev/null 2>&1; then break; fi; sleep 1; done
docker info --format 'Docker {{.ServerVersion}}, {{.Driver}}, {{.OperatingSystem}}'

step "The guided setup loads only what one job needs, and tries it"
as_newcomer "bash $pack/spt-pack.sh init --for build"
[[ $(docker image ls --format '{{.Repository}}' | sort -u) == */spt-native-rocky8 ]]

step "An image loads from a pack with only its own archives, and says what is missing without them"
mkdir -p /home/few/images
for item in "$pack"/*; do [[ $item == */images ]] || ln -s "$item" /home/few/; done
read -r -a needs <<< "$(awk -F'\t' '$1 == "search" { print $4, $1 }' "$pack/images.tsv")"
[[ ${#needs[@]} -gt 1 ]]
for name in "${needs[@]}"; do ln -s "$pack/images/$name".tar.gz* /home/few/images/; done
as_user 'cp -rs /home/few ~/few
    bash ~/few/spt-pack.sh check
    bash ~/few/spt-pack.sh load search
    rm ~/few/images/shared-1.tar.gz*'
if said=$(as_user 'bash ~/few/spt-pack.sh load search' 2>&1); then exit 1; fi
grep -F 'Not here: images/shared-1, for search.' <<< "$said"

step "With only the downloaded files next to the source, spt init finds, checks and unpacks them"
useradd --create-home --uid 1236 visitor
usermod -aG docker visitor
as_visitor() { runuser -u visitor -- env -C /home/visitor HOME=/home/visitor bash -euo pipefail -c "$1"; }
# A small release: the files of one job, as release_files.py makes them. The others were not downloaded, but its list names them.
version=$(basename "$(readlink -f "$pack")")
[[ $version == spt-* ]] || version=spt-small
read -r -a needs <<< "$(awk -F'\t' '$1 == "native-rocky8" { print $4, $1 }' "$pack/images.tsv")"
as_visitor "mkdir -p downloads small/$version/images small/$version/other
    cd small/$version
    for item in $pack/*; do [[ \$item == */images || \$item == */other || \$item == */data ]] || ln -s \$item .; done
    ln -s $pack/other/tools.tar.gz* other/
    cd ~/downloads
    tar -c -h -C ~/small -f $version-start.tar $version
    for name in ${needs[*]}; do
        for item in $pack/images/\$name.tar.gz*; do
            file=\${item##*/}
            ln -s \$item ~/small/$version/images/
            tar -c -h -C ~/small -f $version-\$name\${file#\$name.tar.gz}.tar $version/images/\$file
        done
    done
    sha256sum $version-*.tar > $version.sha256
    echo '$(printf '0%.0s' {1..64})  $version-search.tar' >> $version.sha256
    tar -xf /media/source.tar
    mv $version-start.tar ~/late"
if said=$(as_visitor 'cd ~/downloads/source && scripts/spt init --for build' 2>&1); then exit 1; fi
grep -F "MISSING  $version-start.tar" <<< "$said"
as_visitor "mv ~/late ~/downloads/$version-start.tar
    cd ~/downloads/source && scripts/spt init --for build | tee ~/said
    grep -F 'Not downloaded: search.' ~/said
    grep -F '\"pack\": \"/home/visitor/downloads/$version\"' ~/.config/spt/setup.json
    ~/spt/scripts/spt init --for build
    rm -rf ~/small ~/downloads ~/spt ~/spt-pack ~/spt-data ~/.config/spt ~/said"

step "Load"
as_user "bash $pack/spt-pack.sh load"
du -sh /var/lib/docker || true   # Docker tidies up meanwhile, and a file that goes away then is no fault.
step "Test"
as_user "bash $pack/spt-pack.sh test" || { tail -n 30 /home/tester/spt-pack-test.*/*.log; exit 1; }

step "Unpack, and get the repository"
as_user "bash $pack/spt-pack.sh unpack ~/spt-pack
    git clone --quiet --branch spt-testing-pack ~/spt-pack/tools/spt.bundle ~/spt
    git -C ~/spt log --oneline -1"

step "The guided setup finds secrets and lists packages without the vulnerability data"
said=$(as_newcomer "bash $pack/spt-pack.sh init --for scan" 2>&1) || { echo "$said"; exit 1; }
echo "$said"
grep -F 'known vulnerabilities do not' <<< "$said"

step "The vulnerability data comes later"
[[ ! -e /home/tester/spt-pack/vulnerability-data ]]
if [[ -e /media/whole/data ]]; then
    ln -s /media/whole/data "$pack/"
    as_user "bash $pack/spt-pack.sh check
        bash $pack/spt-pack.sh unpack ~/spt-pack
        ls ~/spt-pack/vulnerability-data/grype-db/grype-db-manifest.json"
else
    # Fetched later, as "Add the data later" in the guide says.
    as_newcomer 'mkdir ~/spt-data/vulnerability-data
        cp -r /media/data/grype-db /media/data/osv ~/spt-data/vulnerability-data/
        ~/spt/scripts/spt init --for scan
        ls ~/spt-data/grype-db/grype-db-manifest.json'
fi

step "Install the file jobs from the pack, as their guide says"
as_user 'export media=~/spt-pack/tools/file-jobs receipt=~/spt-pack/tools/file-jobs-receipt.json
    cat > ~/blocks.py <<"PY"
# Print one Bash block of the guide, by the heading that it follows and its place there.
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text()
part = re.split(r"^## ", text.split(f"\n## {sys.argv[2]}\n", 1)[1], flags=re.MULTILINE)[0]
print(re.findall(r"^```bash\n(.*?)^```$", part, re.MULTILINE | re.DOTALL)[int(sys.argv[3])], end="")
PY
    guide() { python3.12 ~/blocks.py "$media/START-HERE.md" "$@"; }
    guide "First visit" 0 > ~/install.sh
    guide "First visit" 1 | sed "s/^chosen=.*/chosen=(report-convert source-diff report-directory file-inventory)/" >> ~/install.sh
    guide "First visit" 2 >> ~/install.sh
    echo "printf %s \"\$tools\" > ~/tools" >> ~/install.sh
    bash ~/install.sh
    guide "Return without the drive" 0 > ~/return.sh
    cat >> ~/return.sh <<"SH"
mkdir ~/sent && echo first > ~/sent/file.txt
JOB_ID=send "${jobs[@]}" inventory --input ~/sent --artifacts ~/sent-list
list=~/sent-list/results/re-lightweight/raw/inventory.jsonl
sum=$(sha256sum "$list" | cut -d" " -f1)
JOB_ID=same "${jobs[@]}" verify --input ~/sent --inventory "$list" --inventory-sha256 "$sum" --artifacts ~/same
echo changed > ~/sent/file.txt
if JOB_ID=changed "${jobs[@]}" verify --input ~/sent --inventory "$list" --inventory-sha256 "$sum" --artifacts ~/changed; then
    echo "The file jobs accepted a changed file" >&2
    exit 1
fi
JOB_ID=report "${jobs[@]}" validate --input ~/sent-list --expect-job-id send --expect-tool re-lightweight --artifacts ~/report
SH
    tools=$(cat ~/tools) bash ~/return.sh'

step "Start the MCP servers"
as_user 'mkdir -p ~/code && git clone --quiet ~/spt ~/code/sample
    python3.12 ~/spt/mcp-servers/setup.py --projects ~/code --no-clients
    docker compose --project-directory ~/.config/spt-mcp ps
    docker compose --project-directory ~/.config/spt-mcp down'

step "The guided setup adds the other jobs on a later visit"
as_newcomer 'mkdir ~/code && git clone --quiet ~/spt ~/code/sample
    ~/spt/scripts/spt init --for all --projects ~/code || {
        grep -l "^This example failed" ~/spt-data/examples/*.log | xargs -r tail -n 60
        # What a fuzzing example says comes from each of its crash reports.
        find ~/spt-data/examples -name "libfuzzer*.log" -exec tail -n 400 {} +
        exit 1
    }
    docker compose --project-directory ~/.config/spt-mcp ps
    docker compose --project-directory ~/.config/spt-mcp down
    rm -rf ~/spt-pack ~/spt-data ~/.config/spt/folder'

step "Take the commands from the guide: add a package, and rebuild the images"
cat > /home/guide.py <<'PY'
# Print the only block of the guide that starts with the given words.
import pathlib, re, sys
blocks = re.findall(r"^```\w+\n(.*?)^```", pathlib.Path(sys.argv[1]).read_text(), re.MULTILINE | re.DOTALL)
found, = (block for block in blocks if block.startswith(sys.argv[2]))
print(found, end="")
PY
as_user 'guide() { python3.12 /home/guide.py ~/spt-pack-guide.md "$1"; }
    cp /media/pack/START-HERE.md ~/spt-pack-guide.md
    mkdir ~/product && cd ~/product
    guide "FROM " > Dockerfile
    guide "docker build --network=none " > build.sh
    bash -euo pipefail build.sh
    docker run --rm --network=none --entrypoint rpm my-build:1 -q openssl-devel
    cd ~/spt
    guide "in=" > ~/rebuild.sh
    bash -euo pipefail ~/rebuild.sh
    docker image ls --format "{{.Repository}}:{{.Tag}} {{.Size}}" | grep ":mine "'

step "Move from an older version to this pack, back, and up again"
# There is only one pack here, so its images with one more layer stand for the older version. Two jobs are in use.
as_user 'images=registry.internal/security-platform
    version=$(awk -F"\t" "NR == 1 { sub(/.*:/, \"\", \$2); print \$2 }" /media/pack/images.tsv)
    for name in $(cut -f1,5 /media/pack/images.tsv); do docker image rm "$images/spt-$name:$version" "$images/spt-$name:latest" > /dev/null; done
    bash /media/pack/spt-pack.sh load search scanners
    for name in search scanners; do
        printf "FROM $images/spt-$name:latest\nLABEL older=yes\n" | docker build --quiet --network=none -t "$images/spt-$name:0.0.1" -
        docker image tag "$images/spt-$name:0.0.1" "$images/spt-$name:latest"
        docker image rm "$images/spt-$name:$version" > /dev/null
    done
    python3.12 ~/spt/mcp-servers/setup.py --projects ~/code --no-clients
    echo mine > ~/spt/my-notes.txt
    second=registry.example.com/security
    ~/spt/scripts/spt images --name $second
    in_use() { # in_use VERSION: the names, the servers and the folders are all of this version
        local name server
        for name in search scanners; do
            [[ $(docker image inspect --format "{{.Id}}" "$images/spt-$name:latest") == $(docker image inspect --format "{{.Id}}" "$images/spt-$name:$1") ]]
            [[ $(docker image inspect --format "{{.Id}}" "$second/spt-$name:latest") == $(docker image inspect --format "{{.Id}}" "$images/spt-$name:$1") ]]
        done
        for server in $(docker compose --project-directory ~/.config/spt-mcp ps --quiet); do
            [[ $(docker inspect --format "{{.Image}} {{.State.Health.Status}}" "$server") == "$(docker image inspect --format "{{.Id}}" "$images/spt-search:$1") healthy" ]]
        done
        if [[ $1 == 0.0.1 ]]; then [[ -e ~/spt/my-notes.txt ]]; else [[ ! -e ~/spt/my-notes.txt ]]; fi
        echo "All of $1 is in use"
    }
    in_use 0.0.1
    bash /media/pack/spt-pack.sh upgrade --yes | tee ~/upgraded
    grep -E "2 servers are healthy\. Right answers to real questions: ([1-9]) of \1$" ~/upgraded
    in_use "$version"
    ~/.local/bin/spt-version back
    in_use 0.0.1
    bash /media/pack/spt-pack.sh upgrade --yes
    in_use "$version"
    ~/.local/bin/spt-version'

step "Remove the older version, and nothing else"
as_user 'images=registry.internal/security-platform
    docker create --name still-here "$images/spt-scanners:0.0.1"
    list() { docker image ls --format "{{.Repository}}:{{.Tag}} {{.ID}}" | sort; }
    list > ~/images.before
    ~/.local/bin/spt-version remove 0.0.1 | tee ~/removed
    grep "^  removed .*search" ~/removed
    grep "^  kept .*scanners: used by the container still-here" ~/removed
    list | diff <(grep -v "spt-search:0.0.1 " ~/images.before) -
    docker rm still-here
    ~/.local/bin/spt-version remove 0.0.1 | tee ~/removed
    grep "my-notes.txt" ~/removed
    list | diff <(grep -v ":0.0.1 " ~/images.before) -
    # This older version never had a pack, so nothing can tell what somebody added to its tools.
    grep "/tools: its pack was not here" ~/removed
    rm -r ~/.local/share/spt-version/0.0.1/spt/my-notes.txt ~/.local/share/spt-version/0.0.1/spt-pack
    ~/.local/bin/spt-version remove 0.0.1
    [[ ! -e ~/.local/share/spt-version/0.0.1 ]]'

step "Every step of the guide worked"
