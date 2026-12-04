#!/usr/bin/env bash
# Exit on command failure, unset variables, or pipeline errors.
set -euo pipefail
# Move to the repository root so scripts/zap-baseline.sh resolves reliably.
cd "$(dirname "$0")/.."
# Delegate to scripts/zap-baseline.sh in active full-scan mode against localhost with a 2-minute default spider.
ZAP_MODE=full ZAP_MINS="${ZAP_MINS:-2}" exec scripts/zap-baseline.sh "$@"
