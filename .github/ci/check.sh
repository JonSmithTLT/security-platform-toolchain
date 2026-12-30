#!/usr/bin/env bash
# Run from the repository root on Linux x86-64. Never install into the checkout.
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export PATH="$work:$PATH"
kept=
[[ ${GITHUB_ACTIONS:-} == true ]] || kept=${XDG_CACHE_HOME:-$HOME/.cache}/spt-checks

tool() {
    local name=$1 url=$2 digest=$3 member=$4
    echo "Verifying $name"
    # Outside CI, the downloads stay for the next run, which then takes seconds and needs no internet.
    if [[ -n $kept && -f $kept/$digest ]]; then
        cp -- "$kept/$digest" "$work/download"
    else
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --retry 2 --max-time 90 --output "$work/download" "$url"
    fi
    printf '%s  %s\n' "$digest" "$work/download" | sha256sum --check --status - || {
        echo "The download of $name is not the pinned one." >&2
        [[ -z $kept ]] || rm -f -- "$kept/$digest"
        return 1
    }
    if [[ -n $kept && ! -f $kept/$digest ]]; then
        mkdir -p -- "$kept"
        cp -- "$work/download" "$kept/$digest.$$"
        mv -- "$kept/$digest.$$" "$kept/$digest"
    fi
    if [[ $member == - ]]; then
        mv "$work/download" "$work/$name"
    else
        tar -xOf "$work/download" "$member" > "$work/$name"
    fi
    chmod 700 "$work/$name"
}

# Keep scan details local. Never publish a findings file or raw diagnostics on CI.
private_check() {
    if [[ ${GITHUB_ACTIONS:-} == true ]]; then
        if ! "$@" > /dev/null 2>&1; then
            echo "$1 failed. Run this check locally to inspect the result." >&2
            return 1
        fi
    else
        "$@"
    fi
}

# The quickest check with the most to say, so it runs first.
code() {
    tool shellcheck \
        'https://github.com/koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.linux.x86_64.tar.xz' \
        '28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754' 'shellcheck-v0.12.0/shellcheck'
    tool ruff \
        'https://github.com/astral-sh/ruff/releases/download/0.17.7/ruff-x86_64-unknown-linux-gnu.tar.gz' \
        '1dedddb9cf7cf14b1e15192a5b8fc916a0fcab9517ada3a1a861f9cbcdd3a3cf' 'ruff-x86_64-unknown-linux-gnu/ruff'
    tool ty \
        'https://github.com/astral-sh/ty/releases/download/1.5.0/ty-x86_64-unknown-linux-gnu.tar.gz' \
        'de0fbbcdecc1de7c6afc6f27719e342786113836ee1dc493c998b5a311e95e2e' 'ty-x86_64-unknown-linux-gnu/ty'
    tool pyrefly \
        'https://github.com/facebook/pyrefly/releases/download/1.5.3/pyrefly-linux-x86_64.tar.gz' \
        '249cd42414923d4bf3df7db7f2f1d6bb7b2fd4d101389a1bf50844b10bd21f4f' 'pyrefly'
    # It needs Python 3.11 or newer.
    "$(command -v python3.12 || command -v python3)" .github/ci/check_code.py
}

case ${1:-} in
secrets)
    [[ $(git rev-parse --is-shallow-repository) == false ]] || {
        echo 'Gitleaks requires a full checkout.' >&2
        exit 1
    }
    tool gitleaks \
        'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz' \
        '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb' 'gitleaks'
    gitleaks version
    flags=(--config "$PWD/.github/ci/gitleaks.toml" --redact=100 --no-banner --ignore-gitleaks-allow
           --gitleaks-ignore-path "$work")
    # The smoke sample is deliberately invalid. A second, different match must still fail.
    path=tests/containers/functional-smoke/run-functional-smoke.sh
    mkdir -p "$work/control/${path%/*}"
    cp "$path" "$work/control/$path"
    sed 's/testonly/testunit/g' "$path" >> "$work/control/$path"
    status=0
    (cd "$work/control" && gitleaks dir "${flags[@]}" --exit-code 42 .) > /dev/null 2>&1 || status=$?
    if [[ $status != 42 ]]; then
        echo 'The scanner did not reject the modified synthetic control.' >&2
        exit 1
    fi
    echo 'Checking commits reachable from HEAD'
    private_check gitleaks git "${flags[@]}" --log-opts=HEAD .
    echo 'Checking the working tree, including the proposed merge'
    private_check gitleaks dir "${flags[@]}" .
    ;;
code)
    code
    ;;
analyze)
    code
    tool actionlint \
        'https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz' \
        '8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8' 'actionlint'
    tool zizmor \
        'https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz' \
        '3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43' 'zizmor'
    tool hadolint \
        'https://github.com/hadolint/hadolint/releases/download/v2.16.1/hadolint-linux-x86_64' \
        'a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244' '-'
    echo 'Checking Actions workflows'
    actionlint
    private_check zizmor --offline --no-config --no-ignores --no-progress \
        --min-severity medium .github/workflows

    git ls-files -z -- '*.sh' > "$work/scripts"
    mapfile -d '' -t scripts < "$work/scripts"
    (( ${#scripts[@]} > 0 ))
    echo "Checking the syntax of ${#scripts[@]} shell scripts"
    for script in "${scripts[@]}"; do
        bash -n -- "$script"
    done

    # Include opt-in recipes alongside the standard Dockerfiles.
    dockerfiles=(images/*/Dockerfile*)
    [[ -f ${dockerfiles[0]} ]]
    echo "Checking ${#dockerfiles[@]} Dockerfiles"
    hadolint --failure-threshold error --no-color "${dockerfiles[@]}" > "$work/hadolint.log" || {
        cat "$work/hadolint.log" >&2
        exit 1
    }
    ;;
text)
    # Hidden characters in files, file names, commit messages and the PR text. Needs full history.
    # EVENT_NAME, BASE_SHA, HEAD_SHA and BEFORE_SHA come from the workflow. The PR text comes from the file
    # GITHUB_EVENT_PATH: Actions prints each variable of a step, and a log keeps a text that was replaced later.
    # Every step runs, so one run reports every problem. The worst status wins: 2 (could not run), 1, 0.
    check=$PWD/scripts/check_agent_text.py
    status=0
    record() {
        if (( $1 > status )); then
            status=$1
        fi
    }
    rc=0
    python3 "$check" || rc=$?
    record "$rc"
    range=
    case ${EVENT_NAME:-} in
    pull_request|merge_group)
        if [[ -n ${BASE_SHA:-} && -n ${HEAD_SHA:-} ]]; then
            range="$BASE_SHA..$HEAD_SHA"
        else
            echo "check_agent_text: BASE_SHA and HEAD_SHA are required for a $EVENT_NAME event" >&2
            record 2
        fi
        ;;
    push)
        # Includes a merge commit, which carries the PR title and description.
        if [[ ${BEFORE_SHA:-} =~ ^[0-9a-f]{40}$ ]] && git cat-file -e "$BEFORE_SHA^{commit}" 2> /dev/null; then
            range="$BEFORE_SHA..HEAD"
        else
            range='HEAD^!'
        fi
        ;;
    esac
    if [[ -n $range ]]; then
        rc=0
        python3 "$check" --commits "$range" || rc=$?
        record "$rc"
    fi
    if [[ ${EVENT_NAME:-} == pull_request ]]; then
        # A merge commit keeps the PR title and description, so check them before merge.
        mkdir "$work/pr"
        rc=0
        python3 - "${GITHUB_EVENT_PATH:-}" "$work/pr/pull-request-description" << 'PYTHON' || rc=$?
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as file:
        pull = json.load(file)["pull_request"]
    with open(sys.argv[2], "w", encoding="utf-8", newline="") as file:
        file.write(f"{pull['title']}\n\n{pull['body'] or ''}\n")
except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
    sys.exit(f"check_agent_text: no readable pull request text in GITHUB_EVENT_PATH ({type(error).__name__})")
PYTHON
        if (( rc )); then
            record 2
        else
            (cd "$work/pr" && python3 "$check" --pr-text pull-request-description) || rc=$?
            record "$rc"
        fi
    fi
    exit "$status"
    ;;
*)
    echo 'Usage: bash .github/ci/check.sh code|analyze|secrets|text' >&2
    exit 2
    ;;
esac
