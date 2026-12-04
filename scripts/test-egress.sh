#!/usr/bin/env bash
# Exit on command failure, unset variables, or pipeline errors.
set -euo pipefail

# Move to the repository root so docker compose finds docker-compose.yml.
cd "$(dirname "$0")/.."

# Locate the Python binary inside the running web container.
PY_BIN="/python/bin/python3"
if ! docker compose exec -T web test -x "$PY_BIN" 2>/dev/null; then
    PY_BIN="python3"
fi

# Verify that the host nftables egress allowlist blocks https://example.com from the web container.
echo "[1/3] Checking blocked destination (https://example.com)..."
if docker compose exec -T web "$PY_BIN" -c '
import sys, urllib.request
try:
    with urllib.request.urlopen("https://example.com", timeout=5) as resp:
        print(f"UNEXPECTED_SUCCESS status={resp.status}")
        sys.exit(0)
except Exception as err:
    print(f"BLOCKED_AS_EXPECTED error={type(err).__name__}")
    sys.exit(1)
'; then
    echo "FAIL: web container reached https://example.com (egress allowlist did not block it)." >&2
    exit 1
fi

# Verify that the web container can reach the allowlisted HaveIBeenPwned range API and gets HTTP 200.
echo "[2/3] Checking allowlisted destination (https://api.pwnedpasswords.com/range/ABCDE)..."
docker compose exec -T web "$PY_BIN" -c '
import sys, urllib.request
req = urllib.request.Request(
    "https://api.pwnedpasswords.com/range/ABCDE",
    headers={"User-Agent": "Kura-Egress-Check"},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    if resp.status != 200:
        print(f"UNEXPECTED_STATUS status={resp.status}", file=sys.stderr)
        sys.exit(1)
    print(f"ALLOWED_OK status={resp.status}")
'

# Display the nftables inet kura_host web_egress chain packet counters when root or passwordless sudo is available.
echo "[3/3] Inspecting web_egress nftables chain counters..."
if [ "$(id -u)" -eq 0 ]; then
    nft list chain inet kura_host web_egress
elif sudo -n nft list chain inet kura_host web_egress 2>/dev/null; then
    true
else
    echo "Note: run as root (sudo ./scripts/test-egress.sh) on a host with kura.nft loaded to view nft counters."
fi
