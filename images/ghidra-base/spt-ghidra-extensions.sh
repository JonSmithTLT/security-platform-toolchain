#!/usr/bin/env bash
# Lists installed and staged Ghidra extension bundles in the base image.

set -euo pipefail

: "${GHIDRA_HOME:=/opt/ghidra}"
: "${RETSYNC_HOME:=/opt/ret-sync}"

printf 'Ghidra home: %s\n' "${GHIDRA_HOME}"
printf 'Installed extensions:\n'
find "${GHIDRA_HOME}/Ghidra/Extensions" -mindepth 2 -maxdepth 2 -name extension.properties -type f \
    -print | sort | while IFS= read -r properties_file; do
        extension_dir="$(dirname "${properties_file}")"
        name="$(awk -F= '$1 == "name" {print $2; exit}' "${properties_file}")"
        version="$(awk -F= '$1 == "version" {print $2; exit}' "${properties_file}")"
        printf '  - %s %s (%s)\n' "${name:-unknown}" "${version:-unknown}" "${extension_dir}"
    done

printf 'Staged compatibility bundles:\n'
find /opt/ghidra-extension-bundles -maxdepth 3 -type f | sort | sed 's#^#  - #'

if [[ -f "${RETSYNC_HOME}/.spt-source-revision" ]]; then
    printf 'ret-sync source: %s\n' "$(cat "${RETSYNC_HOME}/.spt-source-revision")"
fi
