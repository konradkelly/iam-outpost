#!/usr/bin/env bash
# Verify AWS credentials, run lint and tests, then run the IAM Outpost scan.
#
# Usage: scripts/run_audit.sh [--profile NAME] [--output table|json|sarif] [-- EXTRA_ARGS...]
#   Anything after "--" is passed to iam_outpost, e.g. -- --fail-on HIGH
#
# Status messages and lint/test output go to stderr, so stdout carries only the report
# (safe to pipe JSON into jq or a file).
set -euo pipefail

usage() {
    sed -n '2,8s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"
}

PROFILE=""
OUTPUT_FORMAT="table"
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile) PROFILE="${2:?--profile needs a value}"; shift 2 ;;
        --output)  OUTPUT_FORMAT="${2:?--output needs a value}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        --)        shift; EXTRA_ARGS=("$@"); break ;;
        *)         echo "[ERROR] Unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

# Run from the repo root so ruff and pytest find src/ and tests/.
cd "$(dirname "${BASH_SOURCE[0]}")/.."

PROFILE_ARGS=()
if [[ -n "${PROFILE}" ]]; then
    PROFILE_ARGS=(--profile "${PROFILE}")
fi

for cmd in aws ruff pytest iam_outpost; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "[ERROR] '${cmd}' not found on PATH. Activate the venv and run: pip install -e \".[dev]\"" >&2
        exit 1
    fi
done

echo "[INFO] Verifying AWS credentials${PROFILE:+ for profile: ${PROFILE}}..." >&2
# "${arr[@]+...}" keeps empty arrays safe under set -u on older bash (e.g. macOS bash 3.2).
if ! aws sts get-caller-identity ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"} >/dev/null 2>&1; then
    echo "[ERROR] AWS credentials are missing or expired${PROFILE:+ for profile '${PROFILE}'}." >&2
    echo "        Refresh them (e.g. 'aws sso login${PROFILE:+ --profile ${PROFILE}}') and retry." >&2
    exit 1
fi

echo "[INFO] Running linter and unit tests before live scan..." >&2
ruff check src tests >&2
pytest -q >&2

echo "[INFO] Starting IAM Outpost scan..." >&2
exec iam_outpost \
    --provider aws \
    ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"} \
    --output "${OUTPUT_FORMAT}" \
    ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
