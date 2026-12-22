#!/usr/bin/env bash
set -euo pipefail

PROFILE="${1:-default}"
OUTPUT_FORMAT="${2:-table}"

echo "[INFO] Verifying AWS credentials for profile: ${PROFILE}..."
if ! aws sts get-caller-identity --profile "${PROFILE}" >/dev/null 2>&1; then
    echo "[ERROR] Invalid or expired AWS session. Run 'aws sso login --profile ${PROFILE}' first." >&2
    exit 1
fi

echo "[INFO] Running linter and unit tests before live scan..."
ruff check src tests
pytest -q

echo "[INFO] Starting IAM Outpost scan..."
iam_outpost \
    --provider aws \
    --profile "${PROFILE}" \
    --output "${OUTPUT_FORMAT}"