#!/usr/bin/env bash
# Exit on command failure, unset variables, or pipeline errors.
set -euo pipefail

# Move to the repository root so .zap/rules.tsv, .venv, and docs/evidence/ resolve correctly.
cd "$(dirname "$0")/.."

# Read target URL, demo account email, and demo password from environment variables or an external file.
TARGET="${ZAP_TARGET:-https://localhost/}"
EMAIL="${ZAP_EMAIL:-student@kura.edu}"
PASSWORD_FILE="${ZAP_PASSWORD_FILE:-$HOME/.config/kura/zap-demo-password}"
if [ -z "${ZAP_PASSWORD:-}" ] && [ -r "$PASSWORD_FILE" ]; then ZAP_PASSWORD="$(cat "$PASSWORD_FILE")"; fi
PASSWORD="${ZAP_PASSWORD:?Set ZAP_PASSWORD or put the demo account password in $PASSWORD_FILE}"
# Configure spider duration, TOTP secret file, Python binary, ZAP container image, and report timestamp.
MINS="${ZAP_MINS:-1}"
TOTP_FILE="${ZAP_TOTP_SECRET_FILE:-$HOME/.config/kura/zap-student-totp.secret}"
PYTHON="${ZAP_PYTHON:-.venv/bin/python}"
IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}"
STAMP="$(date +%Y%m%d-%H%M)"
# Select passive baseline scan or active full scan script and evidence output directory.
MODE="${ZAP_MODE:-baseline}"
case "$MODE" in
  baseline) SCAN_SCRIPT="zap-baseline.py"; OUT_DIR="docs/evidence/zap/${STAMP}" ;;
  full) SCAN_SCRIPT="zap-full-scan.py"; OUT_DIR="docs/evidence/zap-full/${STAMP}" ;;
  *) echo "ZAP_MODE must be baseline or full (got '$MODE')" >&2; exit 2 ;;
esac

# Restrict active full scans to localhost or 127.0.0.1 so attack traffic never leaves this host.
case "$MODE:$TARGET" in
  full:https://localhost* | full:https://127.0.0.1* | baseline:*) ;;
  *) echo "Refusing a full (active) scan of '$TARGET'. It only runs against https://localhost." >&2; exit 2 ;;
esac

# Allocate a temporary ZAP working directory and curl cookie jar and delete both on exit.
WRK="$(mktemp -d)"
COOKIE_JAR="$(mktemp)"
trap 'rm -rf "$WRK" "$COOKIE_JAR"' EXIT

# Confirm the local nginx and Django stack responds HTTP 200 on /login/ before starting.
status=$(curl -sk -o /dev/null -w '%{http_code}' "${TARGET%/}/login/" || true)
if [ "$status" != "200" ]; then
  echo "Target ${TARGET%/}/login/ returned HTTP ${status:-none}; start the stack first." >&2
  exit 1
fi

# Fetch /login/ to obtain a CSRF cookie and hidden token, then POST demo credentials to Django.
LOGIN_HTML=$(curl -sk -c "$COOKIE_JAR" "${TARGET%/}/login/")
CSRF_TOKEN=$(printf '%s' "$LOGIN_HTML" | sed -n 's/.*name="csrfmiddlewaretoken" value="\([^"]*\)".*/\1/p' | head -n 1)
if [ -z "$CSRF_TOKEN" ]; then
  echo "Failed to extract CSRF token from /login/" >&2
  exit 1
fi
LOGIN_STATUS=$(curl -sk -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
  -H "Referer: ${TARGET%/}/login/" \
  -H "Origin: ${TARGET%/}" \
  --data-urlencode "csrfmiddlewaretoken=$CSRF_TOKEN" \
  --data-urlencode "email=$EMAIL" \
  --data-urlencode "password=$PASSWORD" \
  "${TARGET%/}/login/" -o /dev/null -w '%{http_code}')

# Complete the second-factor TOTP step at /login/mfa/ when a TOTP secret file exists and login redirected.
if [ -r "$TOTP_FILE" ] && [ "$LOGIN_STATUS" = "302" ]; then
  MFA_HTML=$(curl -sk -b "$COOKIE_JAR" -c "$COOKIE_JAR" "${TARGET%/}/login/mfa/")
  MFA_CSRF=$(printf '%s' "$MFA_HTML" | sed -n 's/.*name="csrfmiddlewaretoken" value="\([^"]*\)".*/\1/p' | head -n 1)
  if [ -n "$MFA_CSRF" ]; then
    # Pass the TOTP secret on stdin to pyotp so it never appears in process command-line arguments.
    TOTP_CODE=$("$PYTHON" -I -c 'import sys, pyotp; print(pyotp.TOTP(sys.stdin.read().strip()).now())' < "$TOTP_FILE")
    LOGIN_STATUS=$(curl -sk -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
      -H "Referer: ${TARGET%/}/login/mfa/" \
      -H "Origin: ${TARGET%/}" \
      --data-urlencode "csrfmiddlewaretoken=$MFA_CSRF" \
      --data-urlencode "code=$TOTP_CODE" \
      "${TARGET%/}/login/mfa/" -o /dev/null -w '%{http_code}')
    unset TOTP_CODE
  fi
fi

# Extract the __Host-kura_session cookie from the curl jar and abort if authentication failed.
SESSION_VAL=$(awk '$6 == "__Host-kura_session" {print $7}' "$COOKIE_JAR")
if [ -z "$SESSION_VAL" ]; then
  echo "Login as $EMAIL failed (HTTP $LOGIN_STATUS): no __Host-kura_session cookie." >&2
  if [ "$LOGIN_STATUS" = "503" ]; then
    echo "HTTP 503 means a dependency is down; check 'docker compose exec vault vault status' (Sealed must be false)." >&2
  else
    echo "Check the credentials or run: docker compose exec web python manage.py seed_demo_data" >&2
  fi
  exit 1
fi

# Verify that the captured session cookie opens the authenticated dashboard with HTTP 200.
AUTH_STATUS=$(curl -sk -o /dev/null -w '%{http_code}' -H "Cookie: __Host-kura_session=$SESSION_VAL" "$TARGET")
if [ "$AUTH_STATUS" != "200" ]; then
  echo "Authenticated probe of $TARGET returned HTTP $AUTH_STATUS (MFA onboarding pending?)" >&2
  exit 1
fi

# Copy .zap/rules.tsv and write a ZAP Replacer config that injects the session cookie on every request.
mkdir -p "$WRK/.zap"
cp .zap/rules.tsv "$WRK/.zap/rules.tsv"
cat > "$WRK/.zap/replacer.prop" <<EOF
replacer.full_list(0).description=kura-local-session
replacer.full_list(0).enabled=true
replacer.full_list(0).matchtype=REQ_HEADER
replacer.full_list(0).matchstr=Cookie
replacer.full_list(0).regex=false
replacer.full_list(0).replacement=__Host-kura_session=${SESSION_VAL}
EOF
unset SESSION_VAL
# Grant read/write access on the temp work dir so uid 1000 inside the ZAP container can write reports.
chmod -R a+rwX "$WRK"

# Run the ZAP container against TARGET while excluding /logout/ so the injected session stays active.
set +e
docker run --rm --network=host -v "$WRK":/zap/wrk/:rw "$IMAGE" \
  "$SCAN_SCRIPT" -t "$TARGET" -m "$MINS" \
  -J report_json.json -w report_md.md -r report_html.html \
  -z "-configfile /zap/wrk/.zap/replacer.prop -config globalexcludeurl.url_list.url(0).regex=.*/logout/.*" \
  -c .zap/rules.tsv
rc=$?
set -e

# Copy generated JSON, Markdown, and HTML reports into docs/evidence/ and propagate ZAP's exit code.
mkdir -p "$OUT_DIR"
cp "$WRK"/report_* "$OUT_DIR"/ 2>/dev/null || true
echo "ZAP exit code: $rc. Reports: $OUT_DIR"
exit "$rc"
