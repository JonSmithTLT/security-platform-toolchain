#!/usr/bin/env bash
# Run from the repository root on a disposable Linux Docker host.
set -euo pipefail
umask 077
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/spt-check.XXXXXXXX")
echo "Qualification files: $work"
tag=${work##*/}
tools="spt-tools-base:$tag"
search="spt-search:$tag"

# COPY retains host modes. Prove the non-root runtime can read the shared
# scripts and schemas even when the builder used owner-only input files.
parent_context="$work/base"
for file in common/{spt-packages.sh,entrypoint.sh,logging.sh,emit-job-report.py,emit-artifact-manifest.py} \
            commands/{answer,command_help,job_answers}.py schemas/*.schema.json images/tools-base/{Dockerfile,own-name.c,requirements.txt}; do
    install -D -m 0600 "$file" "$parent_context/$file"
done
# The report writer must refuse an invalid report. Without jsonschema it only warns.
check_base() {
    docker run --rm --pull=never --network=none -e ARTIFACTS_DIR=/tmp/check "$1" /bin/bash -ec '
        test "$(id -u)" -ne 0
        test -r /usr/local/lib/spt/logging.sh
        for path in /usr/local/bin/{entrypoint.sh,emit-job-report,emit-artifact-manifest}; do
            test -r "$path" && test -x "$path" || exit 1
        done
        for path in /usr/local/share/spt/schemas/*.schema.json; do test -r "$path"; done
        emit-job-report --tool sample --job-id base
        jq -e ".schema == \"spt.answer/1\" and .status == \"ok\" and .data.job.id == \"base\"" /tmp/check/job-report.json
        rm /tmp/check/job-report.json
        if emit-job-report --tool sample --job-id base --extra status=finished; then exit 1; fi
        test ! -e /tmp/check/job-report.json
    '
}
docker build --pull -f "$parent_context/images/tools-base/Dockerfile" -t "$tools" "$parent_context"
check_base "$tools"
# A command that does not exist must fail. Only the Bash of Rocky Linux 8 gave 0 here, so no unit test shows it.
code=0
docker run --rm --pull=never --network=none "$tools" no-such-command || code=$?
[[ $code == 127 ]]
# The tools base is Rocky Linux 8 with its own Python 3.12, and the commands that the tool wrappers call.
docker run --rm --pull=never --network=none "$tools" /bin/bash -ec '
    test "$(id -u):$(id -g)" = 1001:1001
    . /etc/os-release
    test "$ID:${VERSION_ID%%.*}" = rocky:8
    test "$(readlink -f "$(command -v python3)")" = /usr/bin/python3.12
    python3.12 -I -m pip --version
    for name in curl find git jq mountpoint sha256sum tar tini; do command -v "$name"; done
    for list in rpms repos; do test -s "/opt/spt/tools-base-$list.txt"; done
    # The upgraded system was copied into one layer. That must keep the rights and capabilities of its files.
    test "$(stat -c %a /usr/bin/su)" = 4755
    getcap /usr/bin/newuidmap | grep -q cap_setuid
'
# A user ID and groups that the image doesn't know have a name, and a program with more rights doesn't take HOME from its caller.
docker run --rm --pull=never --network=none --read-only --user 4242:4343 --group-add 4444 -e HOME=/work "$tools" /bin/bash -ec '
    test "$(whoami) $(id -gn) $(id -Gn)" = "uid4242 gid4343 gid4343 gid4444"
    test "$(getent passwd 4242)" = "uid4242:x:4242:4343::/work:/bin/bash"
    test "$(getent passwd uid4242)" = "$(getent passwd 4242)"
    python3 -c "import pwd, os; assert pwd.getpwuid(os.getuid()).pw_name == \"uid4242\""
    for other in 4243 uid4243 uid04242 nobody2; do if getent passwd "$other"; then exit 1; fi; done
    if getent group 4445; then exit 1; fi
    test "$(id -un 0) $(id -un 1001)" = "root spt"
    test ! -w /etc/passwd && test ! -w /etc/group
'
# A child image installs packages with dnf. One that needs Rocky's python36 must not take over python3.
docker build -t "$tools-child" - <<EOF
FROM $tools
USER root
RUN dnf -y --setopt=install_weak_deps=False install python3-pip && rpm -q python36 && dnf clean all
USER spt
EOF
check_base "$tools-child"
docker run --rm --pull=never --network=none "$tools-child" \
    python3 -c 'import sys; assert sys.version_info[:2] == (3, 12), sys.version'
[[ $(stat -c %a "$parent_context/common/entrypoint.sh") == 600 ]]

# Fetch the approved Python packages. The build below has no network, as on an offline host.
python3.12 -I -B scripts/fetch_wheelhouse.py --group core-python "$work/wheels"
wheels="$work/wheels/core-python"

# Build the search image from them without a network. One changed wheel must stop the build.
build_search() {
    docker build --network=none --build-arg BASE_IMAGE="$tools" --build-context wheels="$1" \
        -f images/search/Dockerfile -t "$2" .
}
cp -R "$wheels" "$work/changed"
chmod -R u+w "$work/changed"
printf x >> "$(find "$work/changed" -name 'jsonschema-*.whl')"
if build_search "$work/changed" "$search-changed" 2> "$work/changed.log"; then
    echo "The build accepted a changed wheel" >&2
    exit 1
fi
# The log also shows the command, so match only a line that the command printed.
grep -Eq '^#[0-9]+ [0-9.]+ These are not the wheels that requirements/py312-wheels.sha256 names' "$work/changed.log"
build_search "$wheels" "$search"

# Reload the images from an archive, then use the search image as the file jobs' host, with
# no source checkout mounted. validate must accept a valid report and reject an invalid one.
images=("$tools" "$search")
expected=$(docker image inspect --format '{{.Id}}' "${images[@]}")
docker image save --output "$work/images.tar" "${images[@]}"
docker image rm --no-prune "${images[@]}"
docker image load --input "$work/images.tar"
restored=$(docker image inspect --format '{{.Id}}' "${images[@]}")
[[ $restored == "$expected" ]]
echo "Restored tools-base and search $restored"
rm -- "$work/images.tar"
docker run --rm --pull=never --network=none "$search" /bin/bash -ec '
    test "$(id -u)" -ne 0
    python3 -I -c "import sys, jsonschema, sqlite3, ssl; assert sys.version_info[:2] == (3, 12); sqlite3.connect(\":memory:\").execute(\"create virtual table t using fts5(text)\")"
    test -x /usr/bin/git
'
python3.12 tests/containers/qualify_file_jobs.py --engine docker --output "$work/file-jobs" "$search"
