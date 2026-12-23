#!/usr/bin/env bash
# examples/cron/run-toolchain.sh
# Cron-job driver that runs the full security-platform-toolchain pipeline
# against a local repository clone on a schedule.
#
# Install:
#   chmod +x examples/cron/run-toolchain.sh
#   crontab -e
#   # Run every night at 02:00
#   0 2 * * * /path/to/security-platform-toolchain/examples/cron/run-toolchain.sh >> /var/log/spt-cron.log 2>&1

set -euo pipefail

# ── Configuration (override via environment) ──────────────────────────────
REGISTRY="${REGISTRY:-registry.internal/security-platform}"
TAG="${TAG:-latest}"
TARGET_REPO="${TARGET_REPO:-/opt/repos/my-project}"
ARTIFACTS_BASE="${ARTIFACTS_BASE:-/var/spt/artifacts}"
JOB_ID="${JOB_ID:-cron-$(date +%Y%m%dT%H%M%S)}"
LOG_LEVEL="${LOG_LEVEL:-info}"

# ── Derived paths ─────────────────────────────────────────────────────────
ARTIFACTS="${ARTIFACTS_BASE}/${JOB_ID}"
mkdir -p "${ARTIFACTS}"

echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] Starting SPT cron run JOB_ID=${JOB_ID}"

# _run IMAGE [DOCKER OPTION...]. COMMAND names the command, for an image that has several.
_run() {
    local image="$1"; shift
    docker run --rm \
        -e JOB_ID="${JOB_ID}" \
        -e LOG_LEVEL="${LOG_LEVEL}" \
        -e ARTIFACTS_DIR=/artifacts \
        -v "${TARGET_REPO}:/workspace:ro" \
        -v "${ARTIFACTS}:/artifacts" \
        "$@" \
        "${REGISTRY}/${image}:${TAG}" ${COMMAND:+"${COMMAND}"}
}

# ── Stages ────────────────────────────────────────────────────────────────
echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] Stage: secrets"
# Exit codes: 0 clean, 10 secrets found, 20 did not scan. The stage has its own
# folder so later stages keep its job report. Values in its output are redacted.
mkdir -p "${ARTIFACTS}/secrets"
secrets_status=0
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -e JOB_ID="${JOB_ID}" \
    -e LOG_LEVEL="${LOG_LEVEL}" \
    -e ARTIFACTS_DIR=/artifacts \
    -v "${TARGET_REPO}:/workspace:ro" \
    -v "${ARTIFACTS}/secrets:/artifacts" \
    "${REGISTRY}/spt-scanners:${TAG}" run-secrets || secrets_status=$?
case "${secrets_status}" in
    0)  echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] Secrets: clean" ;;
    10) echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] Secrets: found. See ${ARTIFACTS}/secrets/job-report.json" ;;
    *)  echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] Secrets: did not scan (exit ${secrets_status})." \
            "See ${ARTIFACTS}/secrets/logs/secrets.log" ;;
esac

echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] Stage: sbom"
# Its own folder, as for the secrets: it runs as you, and the stages around it as uid 1001.
mkdir -p "${ARTIFACTS}/sbom"
ARTIFACTS="${ARTIFACTS}/sbom" COMMAND=run-sbom _run spt-scanners --user "$(id -u):$(id -g)" -e SBOM_FORMAT=cyclonedx-json || true

echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] Stage: c-cpp-analysis"
# Build spt-native-rocky8 first: see docs/tasks/native-ci.md. It needs an empty folder of its own. Without a
# compile_commands.json in the project only cppcheck runs.
mkdir -p "${ARTIFACTS}/c-cpp-analysis"
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -e JOB_ID="${JOB_ID}" \
    -v "${TARGET_REPO}:/workspace:ro" \
    -v "${ARTIFACTS}/c-cpp-analysis:/artifacts" \
    "${REGISTRY}/spt-native-rocky8:${TAG}" analyze-source --allow-missing-compile-commands || true

# ── Report ─────────────────────────────────────────────────────────────────
echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] Artifacts written to ${ARTIFACTS}"

echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] SPT cron run ${JOB_ID} complete"
# Report the secret scan result to cron: 0 clean, 10 secrets found, 20 did not scan.
exit "${secrets_status}"
