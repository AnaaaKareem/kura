#!/usr/bin/env bash
# Exit on command failure, unset variables, or pipeline errors.
set -euo pipefail

# Configure pgBackRest stanza name, config path, Docker secret path, and target timestamp (default: latest).
STANZA="kura"
CONFIG_FILE="/etc/pgbackrest/pgbackrest.conf"
KEY_FILE="/run/secrets/backup_encryption_key"
TARGET_TIME="${1:-latest}"

echo "[+] Kura point-in-time recovery restore"
echo "[+] Recovery target: '${TARGET_TIME}'"

# 1. Verify encryption key exists
if [ ! -f "${KEY_FILE}" ] && [ -f "./secrets/backup_encryption_key.txt" ]; then
    KEY_FILE="./secrets/backup_encryption_key.txt"
fi

if [ ! -f "${KEY_FILE}" ]; then
    echo "[-] ERROR: Backup encryption key not found at ${KEY_FILE}!" >&2
    exit 1
fi

PGBACKREST_REPO1_CIPHER_PASS="$(tr -d '\r\n' < "${KEY_FILE}")"
if [ -z "${PGBACKREST_REPO1_CIPHER_PASS}" ]; then
    echo "[-] ERROR: Backup encryption key at ${KEY_FILE} is empty!" >&2
    exit 1
fi
export PGBACKREST_REPO1_CIPHER_PASS

# 2. Check if pgbackrest is installed
if ! command -v pgbackrest &> /dev/null; then
    echo "[!] pgbackrest binary not found in current host PATH."
    echo "[*] If running within Docker Compose, execute via container:"
    if [ "${TARGET_TIME}" = "latest" ]; then
        echo "    docker compose exec db pgbackrest --stanza=${STANZA} --type=default restore"
    else
        echo "    docker compose exec db pgbackrest --stanza=${STANZA} --type=time --target=\"${TARGET_TIME}\" --target-action=promote restore"
    fi
    exit 1
fi

# 3. Perform restoration
if [ "${TARGET_TIME}" = "latest" ]; then
    echo "[+] Performing standard restore to latest consistent state..."
    pgbackrest --config="${CONFIG_FILE}" --stanza="${STANZA}" --type=default restore
else
    echo "[+] Performing Point-In-Time Recovery to target timestamp: ${TARGET_TIME}..."
    pgbackrest --config="${CONFIG_FILE}" \
               --stanza="${STANZA}" \
               --type=time \
               --target="${TARGET_TIME}" \
               --target-action=promote \
               restore
fi

echo "[+] Restore completed successfully."
echo "[+] Start PostgreSQL to begin WAL replay and cluster promotion."
